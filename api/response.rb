# Check documented keys, required fields and basic wire types for real site
# responses. No values are printed on failure. This covers the schema subset
# used for inventory, capacity and export. It covers a subset of JSON Schema.
require 'json'
require 'yaml'
require 'time'
require 'ipaddr'
DOC = YAML.safe_load(File.read(File.join(__dir__, 'openapi.yaml'), encoding: 'UTF-8'))
TYPES = {'boolean'=>[TrueClass,FalseClass], 'array'=>[Array], 'string'=>[String],
         'object'=>[Hash], 'integer'=>[Integer], 'null'=>[NilClass]}
def check_schema(schema, value, path)
  if schema.key?('anyOf')
    return if value.nil? && schema['anyOf'].any?{|s| s['type']=='null'}
    return check_schema(schema['anyOf'].find{|s| s['type']!='null'}, value, path)
  end
  if schema.key?('$ref')
    schema = schema.fetch('$ref').split('/').drop(1).reduce(DOC){|root,k| root.fetch(k)}
  end
  if schema.key?('const')
    raise "Unexpected constant at #{path}" unless value == schema.fetch('const')
  else
    kinds = Array(schema.fetch('type'))
    raise "Wrong type at #{path}" unless kinds.any?{|s| TYPES.fetch(s).include?(value.class)}
  end
  if schema.key?('minimum') && value < schema.fetch('minimum')
    raise "Out of bounds at #{path}"
  end
  if schema.key?('maximum') && value > schema.fetch('maximum')
    raise "Out of bounds at #{path}"
  end
  if schema.key?('enum') && !schema.fetch('enum').include?(value)
    raise "Unexpected value at #{path}"
  end
  case value
  when Hash
    properties = schema['properties'] || {}
    missing = Array(schema['required']) - value.keys
    raise "Missing #{missing.join(',')} at #{path}" unless missing.empty?
    return if properties.empty? && !schema.key?('additionalProperties')
    value.each do |k,v|
      field = properties[k] || schema['additionalProperties']
      raise "Undocumented property at #{path}" unless field.is_a?(Hash)
      check_schema(field, v, path+'.'+(properties.key?(k) ? k : '*'))
    end
  when Array
    value.each_with_index{|item,i| check_schema(schema.fetch('items'), item, "#{path}[#{i}]")}
  when String
    if schema.key?('pattern') && !Regexp.new(schema.fetch('pattern')).match?(value)
      raise "Unexpected format at #{path}"
    end
    case schema['format']
    when 'date-time'
      Time.iso8601(value)
    when 'ipv4'
      ip=IPAddr.new(value)
      raise ArgumentError unless ip.ipv4? && ip.to_s==value
    end
  end
rescue ArgumentError
  raise "Invalid format at #{path}"
end

if __FILE__==$0
  kind = ARGV.fetch(0)
  case kind
  when 'inventory'
    response = DOC.fetch('components').fetch('responses').fetch('Inventory')
  when 'export'
    response = DOC.fetch('paths').fetch('/export').fetch('get').fetch('responses').fetch('200')
  when 'domains', 'move', 'restore'
    response = DOC.fetch('components').fetch('responses').fetch(kind.capitalize)
  when 'overview', 'find', 'windows', 'device', 'challenges', 'networks', 'networksheet', 'records', 'recordchanges', 'signing', 'explain', 'tickets'
    response = DOC.fetch('paths').fetch('/'+ARGV[0]).fetch('get').fetch('responses').fetch('200')
  when 'sites'
    response = DOC.fetch('paths').fetch('/sites').fetch('get').fetch('responses').fetch('200')
  when 'plan'
    response = DOC.fetch('paths').fetch('/plan').fetch('get').fetch('responses').fetch('200')
  when 'capacity', 'renumber'
    response = DOC.fetch('paths').fetch('/'+kind).fetch('post').fetch('responses').fetch('200')
  when 'key'
    response = DOC.fetch('paths').fetch('/signing').fetch('post').fetch('responses').fetch('200')
  when 'network', 'record'
    response = DOC.fetch('paths').fetch('/'+kind+'s').fetch('post').fetch('responses').fetch('200')
  else
    abort 'Use inventory, sites, overview, find, windows, device, challenges, plan, capacity, networks, networksheet, network, renumber, records, recordchanges, record, signing, key, explain, tickets or export and pipe the response on stdin'
  end
  begin
    value = JSON.parse(STDIN.binmode.read.force_encoding('UTF-8'))
  rescue JSON::ParserError
    abort 'Expected one complete JSON response'
  end
  check_schema(response.fetch('content').fetch('application/json').fetch('schema'), value, kind)
  puts "PASS #{kind} response fields and basic wire types"
end
