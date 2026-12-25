# Run with ruby api/check.rb. Structural checks only.
require 'yaml'
doc = YAML.safe_load(File.read(File.join(__dir__, 'openapi.yaml'), encoding: 'UTF-8'))
def validate_refs(obj, doc)
  if obj.is_a?(Hash)
    if obj.key?('$ref')
      key = obj.fetch('$ref')
      raise "unsupported reference #{key}" unless key.start_with?('#/')
      key[2..].split('/').reduce(doc) { |current, part| current.fetch(part) }
    end
    obj.each_value { |value| validate_refs(value,doc) }
  elsif obj.is_a?(Array)
    obj.each { |value| validate_refs(value,doc) }
  end
end
validate_refs(doc,doc)
operations=doc.fetch('paths').flat_map do |path,methods|
  methods.map do |method,op|
    raise path unless op['responses'].key?('200') && op['responses'].key?('default')
    raise path unless method!='post' || op.fetch('requestBody')
    "#{method.upcase} /v1#{path}"
  end
end
routes=%w[main.go sites.go].map{|f| File.read(File.join(__dir__, '../cmd/zonectl', f), encoding: 'UTF-8')}.join.scan(/(?:GET|POST) \/v1\/[a-z0-9-]+/).uniq
raise 'API path mismatch' unless operations.sort == routes.sort
puts "PASS #{operations.length} documented routes, local references and request and response declarations"
# Validate the closed request shapes the command-line client must supply.
schemas = doc.fetch('components').fetch('schemas')
def exact_fields(schema, expected)
  raise 'required JSON fields differ' unless schema.fetch('required').sort == expected.sort
  raise 'unexpected JSON fields' unless schema.fetch('properties').keys.sort == expected.sort
end
def body(operation)
  operation.fetch('requestBody').fetch('content').fetch('application/json').fetch('schema')
end
paths = doc.fetch('paths')
capacity = body(paths.fetch('/capacity').fetch('post'))
exact_fields(capacity,%w[Block Bits Used Excluded Target TargetUsed])
raise 'open worksheet' unless capacity['additionalProperties']==false
plan = body(paths.fetch('/plan').fetch('post'))
exact_fields(plan,%w[Revision])
raise 'open plan revision' unless plan['additionalProperties']==false
{'records'=>%w[Action ID Of Rows Revision Reason Until],'signing'=>%w[Action ID Zone Kind Revision Reason],'networks'=>%w[Action ID Rows Revision Reason],'renumber'=>%w[Target],'bulk'=>%w[Action Batch Rows Revision],'sighting'=>%w[Location Server Name Type Status Values Observed],'move'=>%w[Action Revision Reason],'restore'=>%w[Reason Revision],'session'=>%w[ID Verifier],'delegation'=>%w[Check],'freeze'=>%w[ID From Until Reason],'unfreeze'=>%w[ID Reason],'unschedule'=>%w[ID Revision Reason],'cancel'=>%w[ID Revision Reason],'challenge'=>%w[ID Host Value],'unchallenge'=>%w[ID]}.each do |name, expected|
  window = body(paths.fetch('/'+name).fetch('post'))
  exact_fields(window,expected)
  raise name unless window['additionalProperties']==false
end
schedule = body(paths.fetch('/schedule').fetch('post'))
exact_fields(schedule.merge('properties'=>schedule.fetch('properties').reject{|k,_| k=='After'}),%w[ID Revision Start Until])
raise 'open schedule' unless schedule['additionalProperties']==false && schedule['properties']['After']['type']=='array'
proposal = body(paths.fetch('/request').fetch('post'))
request = proposal.fetch('properties').fetch('Request')
exact_fields(proposal,%w[ID Request])
exact_fields(request,%w[Device Name Owner Reason RetireOn])
raise 'open proposal shape' unless [proposal,request].all?{|s| s['additionalProperties']==false}
exact_fields(schemas.fetch('Decision'),%w[ID Revision])
revision = body({'requestBody'=>doc.fetch('components').fetch('requestBodies').fetch('Revision')})
raise 'open decision' unless revision['unevaluatedProperties']==false && revision['$ref']=='#/components/schemas/Decision'
%w[approve apply review withdraw release].each do |name|
  raise name unless paths.fetch('/'+name).fetch('post').fetch('requestBody')['$ref']=='#/components/requestBodies/Revision'
end
{'retire'=>%w[Reason], 'observe'=>%w[Device Address DNS Domain Forward Reverse Location Bound Renewed Queried Lifetime]}.each do |name, expected|
  input = body(paths.fetch('/'+name).fetch('post'))
  base, detail = input.fetch('allOf')
  raise name unless input['unevaluatedProperties']==false && base['$ref']=='#/components/schemas/Decision'
  exact_fields(detail,expected)
end
puts "PASS 24 closed JSON action shapes"
require_relative 'response'
answer=schemas.fetch('Answer')
valid={'Server'=>'resolver','Name'=>'unit.lab.test.','Type'=>'A','Values'=>nil,'TTL'=>0,
       'NegativeTTL'=>30,'Status'=>'NXDOMAIN',
       'Source'=>{'System'=>'resolver','Location'=>'lab/internal','Problem'=>'',
         'Observed'=>'2026-12-23T12:00:00Z','Expires'=>'2026-12-23T12:00:30Z'}}
check_schema(answer, valid, 'answer')
bad=[valid.reject{|k,_|k=='Name'}, valid.merge('Source'=>{}), valid.merge('TTL'=>-1),
     valid.merge('NegativeTTL'=>'30'), valid.merge('Values'=>[1]), valid.merge('extra'=>true)]
bad.each do |sample|
  begin
    check_schema(answer, sample, 'answer')
  rescue RuntimeError
    next
  end
  raise 'invalid response accepted'
end
puts 'PASS malformed response regression cases'
