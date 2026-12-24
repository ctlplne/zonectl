#!/usr/bin/env ruby
# Offline render checks. Never contact a Kubernetes context.
require "json"
require "open3"
require "yaml"

ENV["KUBECONFIG"] = File::NULL
chart = ARGV.fetch(0)
values = {"image.repository" => "offline.test/ctlplne/zonectl", "image.digest" => "sha256:" + "a"*64,
          "siteSecret" => "lab-site", "postgresInstance" => "lab-pg"}
def helm(args, values, valid = true, json = {})
  flags = values.flat_map { |key, value| ["--set-string", "#{key}=#{value}"] } +
          json.flat_map { |key, value| ["--set-json", "#{key}=#{JSON.generate(value)}"] }
  data, errors, status = Open3.capture3("helm", *args, *flags)
  if valid
    abort errors + data unless status.success?
  elsif status.success? || !errors.include?("schema")
    abort "Expected a values schema rejection for #{values.keys} — #{errors}"
  end
  data
end

helm(["lint", "--strict", chart], values)
render = ["template", "bench", chart]
[{}, values.merge("image.digest" => "latest"), values.merge("image.repository" => "offline.test/site:tag"),
 values.merge("siteSecret" => "../secret"), values.merge("postgresInstance" => "*"),
 values.merge("operatorToken" => "unexpected"), values.merge("replicas" => "2")].each do |bad|
  helm(render, bad, false)
end
docs = YAML.load_stream(helm(render, values))
abort "extra resources" unless docs.map { |r| r.fetch("kind") }.sort == %w[Deployment NetworkPolicy]
policy = docs.find { |r| r["kind"] == "NetworkPolicy" }.fetch("spec")
workload = docs.find { |r| r["kind"] == "Deployment" }.fetch("spec")
abort "multiple writers" unless workload["replicas"] == 1 && workload.dig("strategy", "type") == "Recreate"
selector = workload.fetch("selector")
abort "selector mismatch" unless selector == policy["podSelector"] && selector["matchLabels"] == workload.dig("template","metadata","labels")
peer = {"podSelector" => {"matchLabels" => {"app.kubernetes.io/name" => "postgresql", "app.kubernetes.io/instance" => "lab-pg"}}}
abort "exposure" unless policy["policyTypes"].sort == %w[Egress Ingress] && policy["ingress"] == [] &&
  policy["egress"] == [{"to"=>[peer], "ports"=>[{"protocol"=>"TCP","port"=>5432}]}]
pod = workload.dig("template","spec")
abort "host access" unless pod.keys.sort == %w[automountServiceAccountToken containers enableServiceLinks securityContext volumes]
abort "service identity" unless pod["automountServiceAccountToken"] == false && pod["enableServiceLinks"] == false
guard = pod.fetch("securityContext")
abort "user" unless guard["runAsNonRoot"] && guard.values_at("runAsUser","runAsGroup","fsGroup") == [65532]*3 && guard.dig("seccompProfile","type") == "RuntimeDefault"
abort "unexpected containers or mounts" unless pod["containers"].size == 1 && pod["volumes"].size == 1
c = pod.fetch("containers").first
abort "image" unless c["image"] == values["image.repository"]+"@"+values["image.digest"] && c["imagePullPolicy"] == "Never"
abort "container" unless c["args"] == ["serve","/etc/zonectl/server.json"] && !c.key?("ports") && !c.key?("command")
abort "readiness" unless c.dig("readinessProbe","exec","command") == ["/usr/bin/zonectl","ready"] && !c.key?("livenessProbe")
abort "permissions" unless c["securityContext"] == {"readOnlyRootFilesystem"=>true,"allowPrivilegeEscalation"=>false,"capabilities"=>{"drop"=>["ALL"]}}
abort "credentials" unless c["env"] == [{"name"=>"ZONECTL_DB","valueFrom"=>{"secretKeyRef"=>{"key"=>"database","name"=>"lab-site"}}}]
abort "mount" unless c["volumeMounts"] == [{"name"=>"site","mountPath"=>"/etc/zonectl","readOnly"=>true}]
files = %w[server.json db-ca.crt].map { |k| {"key"=>k,"path"=>k} }
abort "secret" unless pod["volumes"] == [{"name"=>"site","secret"=>{"secretName"=>"lab-site","defaultMode"=>0440,"items"=>files}}]
# Optional settings open exactly what they name.
[{"destinations"=>[{"cidr"=>"0.0.0.0/0","port"=>443}]}, {"destinations"=>[{"cidr"=>"192.0.2.0/24","port"=>443}]}, {"destinations"=>[{"cidr"=>"192.0.2.80/32"}]},
 {"destinations"=>[{"cidr"=>"192.0.2.80/32","port"=>0}]}, {"files"=>["../key"]}, {"files"=>["server.json"]}, {"files"=>["database"]}, {"hosts"=>[{"name"=>"*","address"=>"192.0.2.80"}]}].each do |bad|
  helm(render, values, false, bad)
end
docs = YAML.load_stream(helm(render, values, true, "destinations"=>[{"cidr"=>"192.0.2.80/32","port"=>443},{"cidr"=>"2001:db8::80/128","port"=>8443}], "files"=>["login-secret"], "hosts"=>[{"name"=>"id.example.com","address"=>"192.0.2.80"}]))
opened = docs.find { |r| r["kind"] == "NetworkPolicy" }.dig("spec","egress")
abort "destinations" unless opened == policy["egress"] + [["192.0.2.80/32",443],["2001:db8::80/128",8443]].map { |cidr,port| {"to"=>[{"ipBlock"=>{"cidr"=>cidr}}],"ports"=>[{"protocol"=>"TCP","port"=>port}]} }
wide = docs.find { |r| r["kind"] == "Deployment" }.dig("spec","template","spec")
abort "hosts" unless wide["hostAliases"] == [{"ip"=>"192.0.2.80","hostnames"=>["id.example.com"]}]
abort "files" unless wide["volumes"].first.dig("secret","items") == files + [{"key"=>"login-secret","path"=>"login-secret"}]
abort "optional settings changed more" unless wide.reject { |k,_| %w[hostAliases volumes].include?(k) } == pod.reject { |k,_| k == "volumes" }
puts "PASS Helm lint, fifteen invalid configurations, isolated management deployment, database-only policy and exact optional destinations"
