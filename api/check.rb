# Run with ruby api/check.rb. Structural checks only.
require 'yaml'
doc = YAML.safe_load(File.read(File.join(__dir__, 'openapi.yaml')))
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
routes=File.read(File.join(__dir__, '../cmd/zonectl/main.go')).scan(/(?:GET|POST) \/v1\/[a-z0-9-]+/).uniq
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
puts "PASS eight closed JSON action shapes"
