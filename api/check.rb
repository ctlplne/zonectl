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
