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
 values.merge("siteSecret" => "../secret"), values.merge("siteSecret" => "a..b"), values.merge("postgresInstance" => "*"),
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
abort "host access" unless pod.keys.sort == %w[automountServiceAccountToken containers enableServiceLinks securityContext terminationGracePeriodSeconds tolerations volumes]
abort "lost node" unless pod["tolerations"] == %w[unreachable not-ready].map { |k| {"key"=>"node.kubernetes.io/#{k}","operator"=>"Exists","effect"=>"NoExecute","tolerationSeconds"=>60} }
abort "service identity" unless pod["automountServiceAccountToken"] == false && pod["enableServiceLinks"] == false
guard = pod.fetch("securityContext")
abort "user" unless guard["runAsNonRoot"] && guard.values_at("runAsUser","runAsGroup","fsGroup") == [65532]*3 && guard.dig("seccompProfile","type") == "RuntimeDefault"
abort "unexpected containers or mounts" unless pod["containers"].size == 1 && pod["volumes"].size == 1
c = pod.fetch("containers").first
abort "image" unless c["image"] == values["image.repository"]+"@"+values["image.digest"] && c["imagePullPolicy"] == "Never"
abort "container" unless c["args"] == ["serve","/etc/zonectl/server.json"] && !c.key?("ports") && !c.key?("command")
abort "readiness" unless c.dig("readinessProbe","exec","command") == ["/usr/bin/zonectl","ready"]
# A database outage must never restart management.
abort "liveness" unless c.dig("livenessProbe","exec","command") == ["/usr/bin/zonectl","alive"]
abort "resources" unless c["resources"] == {"requests"=>{"cpu"=>"50m","memory"=>"128Mi"},"limits"=>{"memory"=>"1Gi"}}
abort "permissions" unless c["securityContext"] == {"readOnlyRootFilesystem"=>true,"allowPrivilegeEscalation"=>false,"capabilities"=>{"drop"=>["ALL"]}}
abort "credentials" unless c["env"] == [{"name"=>"ZONECTL_DB_FILE","value"=>"/etc/zonectl/database"}]
abort "mount" unless c["volumeMounts"] == [{"name"=>"site","mountPath"=>"/etc/zonectl","readOnly"=>true}]
files = %w[server.json db-ca.crt database].map { |k| {"key"=>k,"path"=>k} }
abort "secret" unless pod["volumes"] == [{"name"=>"site","secret"=>{"secretName"=>"lab-site","defaultMode"=>0440,"items"=>files}}]
# Optional settings open exactly what they name.
[{"destinations"=>[{"cidr"=>"0.0.0.0/0","port"=>443}]}, {"destinations"=>[{"cidr"=>"192.0.2.0/24","port"=>443}]}, {"destinations"=>[{"cidr"=>"192.0.2.80/32"}]},
 {"destinations"=>[{"cidr"=>"192.0.2.80/32","port"=>0}]}, {"files"=>["../key"]}, {"files"=>["server.json"]}, {"files"=>["database"]}, {"hosts"=>[{"name"=>"*","address"=>"192.0.2.80"}]},
 {"databasePort"=>0}, {"caBundle"=>"database"}, {"resources"=>{"limits"=>{"memory"=>"much"}}}].each do |bad|
  helm(render, values, false, bad)
end
docs = YAML.load_stream(helm(render, values, true, "destinations"=>[{"cidr"=>"192.0.2.80/32","port"=>443},{"cidr"=>"2001:db8::80/128","port"=>8443}], "files"=>["login-secret"], "hosts"=>[{"name"=>"id.example.com","address"=>"192.0.2.80"}]))
opened = docs.find { |r| r["kind"] == "NetworkPolicy" }.dig("spec","egress")
abort "destinations" unless opened == policy["egress"] + [["192.0.2.80/32",443],["2001:db8::80/128",8443]].map { |cidr,port| {"to"=>[{"ipBlock"=>{"cidr"=>cidr}}],"ports"=>[{"protocol"=>"TCP","port"=>port}]} }
wide = docs.find { |r| r["kind"] == "Deployment" }.dig("spec","template","spec")
abort "hosts" unless wide["hostAliases"] == [{"ip"=>"192.0.2.80","hostnames"=>["id.example.com"]}]
abort "files" unless wide["volumes"].first.dig("secret","items") == files + [{"key"=>"login-secret","path"=>"login-secret"}]
abort "optional settings changed more" unless wide.reject { |k,_| %w[hostAliases volumes].include?(k) } == pod.reject { |k,_| k == "volumes" }
# A database outside the namespace, and public certificate authorities.
outside = values.reject { |k,_| k == "postgresInstance" }
_, errors, status = Open3.capture3("helm", *render, *outside.flat_map { |k,v| ["--set-string", "#{k}=#{v}"] })
abort "no way to a database" if status.success? || !errors.include?("Name the database")
docs = YAML.load_stream(helm(render, outside.merge("caBundle"=>"public-ca.pem"), true, "destinations"=>[{"cidr"=>"192.0.2.90/32","port"=>6432}]))
abort "outside database" unless docs.find { |r| r["kind"] == "NetworkPolicy" }.dig("spec","egress") == [{"to"=>[{"ipBlock"=>{"cidr"=>"192.0.2.90/32"}}],"ports"=>[{"protocol"=>"TCP","port"=>6432}]}]
c = docs.find { |r| r["kind"] == "Deployment" }.dig("spec","template","spec")
abort "authorities" unless c["containers"].first["env"].last == {"name"=>"SSL_CERT_FILE","value"=>"/etc/zonectl/public-ca.pem"} && c["volumes"].first.dig("secret","items").last == {"key"=>"public-ca.pem","path"=>"public-ca.pem"}
port = YAML.load_stream(helm(render, values, true, "databasePort"=>6432, "resources"=>{"limits"=>{"memory"=>"2Gi","cpu"=>"1.5"}}))
abort "database port" unless port.find { |r| r["kind"] == "NetworkPolicy" }.dig("spec","egress",0,"ports",0,"port") == 6432
puts "PASS Helm lint, twenty invalid configurations, isolated management deployment, database-only policy, a database elsewhere and exact optional destinations"
