# frozen_string_literal: true

require "date"
require "digest"
require "json"
require "time"
require "yaml"

# Run only after create_trivy_baseline.py has verified the DB and four reports.
# No data here can extend a scanner exception or change the release gate.
module TrivyRenewal
  BASELINE = ".trivy-unfixed-baseline.json"
  MANIFEST = ".trivy-baseline-review.json"
  GAP = ".security-scanner-gaps.yml"

  module_function

  def compare(previous, candidate, old_manifest, manifest, today)
    raise "candidate must be generated today" unless candidate.fetch("reviewed_at") == today.iso8601
    raise "unexpected review window" unless candidate.fetch("review_before") == (today + 30).iso8601
    raise "future baseline" if Date.iso8601(previous.fetch("reviewed_at")) > today
    raise "scanner profile changed" unless manifest.fetch("scanner") == old_manifest.fetch("scanner")

    before, after = [previous, candidate].map do |baseline|
      Time.iso8601(baseline.fetch("minimum_db_updated_at").fetch("vulnerability"))
    end
    raise "database moved backwards" if after < before

    %w[schema_version images coverage vulnerability_coverage].select do |field|
      previous.fetch(field) != candidate.fetch(field)
    end
  end

  def verify_curl(report, image, arch, gap)
    evidence = gap.fetch("scanner_evidence")
    expected = evidence.fetch("images").fetch(image)
    debian = report.fetch("Results").find { |result| result.fetch("Type") == "debian" }
    rows = debian.fetch("Vulnerabilities").select { |v| v.fetch("VulnerabilityID") == gap.fetch("cve") }
    valid = rows.length == expected.fetch("package_rows").fetch(arch) &&
            rows.map { |v| v.fetch("PkgName") }.sort == expected.fetch("packages").sort &&
            rows.all? do |v|
              v.fetch("InstalledVersion") == gap.fetch("installed_version") &&
                v.fetch("Severity") == evidence.fetch("severity") &&
                v.fetch("Status") == evidence.fetch("status") &&
                v["FixedVersion"] == evidence.fetch("fixed_version")
            end
    raise "curl finding changed in #{image}/#{arch}" unless valid

    (expected.fetch("packages") & %w[libcurl3-gnutls libcurl4]).each do |name|
      library = debian.fetch("Packages").find { |pkg| pkg.fetch("Name") == name }
      deps = library.fetch("DependsOn").map { |dep| dep.split("@").first }
      unless deps.include?("libssh2-1") && deps.grep(/\Alibssh-/).empty?
        raise "curl SSH backend changed in #{image}/#{arch}"
      end
    end
  end

  def load_pair(dir)
    bytes = File.binread(File.join(dir, BASELINE))
    manifest = JSON.parse(File.binread(File.join(dir, MANIFEST)))
    raise "baseline digest mismatch" unless Digest::SHA256.hexdigest(bytes) == manifest.fetch("baseline").fetch("sha256")
    [JSON.parse(bytes), manifest]
  end

  def prepare(dir, reports, today)
    previous, old_manifest = load_pair(".")
    candidate, manifest = load_pair(dir)
    changes = compare(previous, candidate, old_manifest, manifest, today)

    dates = YAML.safe_load(File.read(".trivyignore.yaml"), permitted_classes: [Date])
                .fetch("vulnerabilities").map { |v| Date.iso8601(v.fetch("expired_at").to_s) }
    raise "expired scanner exception" if dates.min <= today
    puts "Earliest independent scanner exception expires on #{dates.min}."
    puts "::warning::Scanner exception review due by #{dates.min}" if dates.min <= today + 14

    unless changes.empty?
      puts "::warning::Review required for changed #{changes.join(', ')}. No automatic commit."
      puts "Current review expires on #{previous.fetch('review_before')}."
      return "review"
    end

    config = File.read(GAP)
    gap = YAML.safe_load(config).fetch("gaps").fetch(0)
    %w[delivery development].product(%w[amd64 arm64]).each do |image, arch|
      binding = manifest.fetch("reports").fetch(image).fetch(arch)
      bytes = File.binread(File.join(reports, "trivy-#{image}-#{arch}.json"))
      raise "report digest mismatch" unless Digest::SHA256.hexdigest(bytes) == binding.fetch("sha256")
      raise "fixable findings" unless binding.fetch("fixable_high_critical_count").zero?
      verify_curl(JSON.parse(bytes), image, arch, gap)
    end

    { "reviewed_at" => candidate.fetch("reviewed_at"),
      "review_before" => candidate.fetch("review_before"),
      "vulnerability_db_updated_at" => candidate.fetch("minimum_db_updated_at").fetch("vulnerability") }.each do |key, value|
      pattern = /^( +#{key}: )"[^"]+"$/
      raise "ambiguous #{key}" unless config.scan(pattern).length == 1
      config.sub!(pattern) { %(#{$1}"#{value}") }
    end
    File.write(File.join(dir, GAP), config)
    return "unchanged" if candidate.fetch("review_before") <= previous.fetch("review_before")

    "renew"
  end
end

if $PROGRAM_NAME == __FILE__
  result = TrivyRenewal.prepare(ARGV.fetch(0), ARGV.fetch(1), Time.now.utc.to_date)
  puts "Renewal decision: #{result}"
  File.open(ENV.fetch("GITHUB_OUTPUT"), "a") { |f| f.puts "decision=#{result}" }
end
