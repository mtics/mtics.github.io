# frozen_string_literal: true

require "minitest/autorun"
require "tmpdir"
require "fileutils"
require_relative "../bin/review_trivy_renewal"

class TrivyRenewalTest < Minitest::Test
  include TrivyRenewal
  ROOT = File.expand_path("..", __dir__)

  def setup
    @previous, @old_manifest = load_pair(ROOT)
    @today = Date.iso8601(@previous.fetch("reviewed_at")) + 7
    @candidate = @previous.merge("reviewed_at" => @today.iso8601, "review_before" => (@today + 30).iso8601)
    @manifest = Marshal.load(Marshal.dump(@old_manifest))
  end

  def changes
    compare(@previous, @candidate, @old_manifest, @manifest, @today)
  end

  def test_new_evidence_for_identical_inventory
    @manifest["reports"]["development"]["arm64"]["image_id"] = "sha256:" + "7" * 64
    assert_empty changes
  end

  def test_change_in_any_inventory_requires_review
    %w[images coverage vulnerability_coverage].each do |key|
      @candidate[key] = {}
      assert_equal [key], changes
      @candidate[key] = @previous[key]
    end
    rows = JSON.parse(JSON.generate(@previous["vulnerability_coverage"]))
    rows["development"]["arm64"].find { |v| v["Severity"] == "LOW" }["FindingInventorySHA256"] = "0" * 64
    @candidate["vulnerability_coverage"] = rows
    assert_equal ["vulnerability_coverage"], changes
  end

  def test_rejects_changed_profile_stale_db_and_wrong_window
    @manifest["scanner"]["scan_profile"]["ignore_file"]["sha256"] = "0" * 64
    assert_raises(RuntimeError) { changes }
    @manifest = @old_manifest
    @candidate["minimum_db_updated_at"] = { "vulnerability" => "2000-01-01T00:00:00Z" }
    assert_raises(RuntimeError) { changes }
    @candidate["minimum_db_updated_at"] = @previous["minimum_db_updated_at"]
    @candidate["review_before"] = (@today + 31).iso8601
    assert_raises(RuntimeError) { changes }
  end

  def report_for(gap, image)
    names = gap.dig("scanner_evidence", "images", image, "packages")
    rows = names.map do |name|
      { "PkgName" => name, "InstalledVersion" => gap.fetch("installed_version"),
        "VulnerabilityID" => gap.fetch("cve"), "Severity" => "LOW", "Status" => "affected" }
    end
    packages = names.map { |name| { "Name" => name, "DependsOn" => ["libssh2-1@1.0"] } }
    { "Results" => [{ "Type" => "debian", "Vulnerabilities" => rows, "Packages" => packages }] }
  end

  def test_curl_backend_and_rows_must_still_match
    gap = YAML.safe_load(File.read(File.join(ROOT, GAP))).fetch("gaps").first
    report = report_for(gap, "development")
    verify_curl(report, "development", "arm64", gap)
    report["Results"][0]["Packages"][1]["DependsOn"] << "libssh-4@1.0"
    assert_raises(RuntimeError) { verify_curl(report, "development", "arm64", gap) }
    report = report_for(gap, "delivery")
    report["Results"][0]["Vulnerabilities"][0]["FixedVersion"] = "9.0"
    assert_raises(RuntimeError) { verify_curl(report, "delivery", "amd64", gap) }
  end

  def test_prepare_in_scratch_directory_only
    Dir.mktmpdir do |root|
      [BASELINE, MANIFEST, GAP].each { |name| FileUtils.cp(File.join(ROOT, name), root) }
      Dir.chdir(root) do
        Dir.mkdir("candidate")
        File.write(".trivyignore.yaml", "vulnerabilities:\n  - expired_at: #{@today + 60}\n")
        gap = YAML.safe_load(File.read(GAP)).fetch("gaps").first
        @manifest.fetch("reports").each do |image, arches|
          arches.each do |arch, entry|
            file = "trivy-#{image}-#{arch}.json"
            File.write(file, JSON.generate(report_for(gap, image)))
            entry["sha256"] = Digest::SHA256.file(file).hexdigest
          end
        end
        File.write("candidate/#{BASELINE}", JSON.generate(@candidate))
        @manifest["baseline"]["sha256"] = Digest::SHA256.file("candidate/#{BASELINE}").hexdigest
        File.write("candidate/#{MANIFEST}", JSON.generate(@manifest))
        assert_equal "renew", prepare("candidate", ".", @today)
        updated = YAML.safe_load(File.read("candidate/#{GAP}")).fetch("gaps").first
        assert_equal (@today + 30).iso8601, updated.fetch("review_before")
        assert_equal File.read(File.join(ROOT, GAP)), File.read(GAP)
        FileUtils.cp("candidate/#{BASELINE}", BASELINE)
        FileUtils.cp("candidate/#{MANIFEST}", MANIFEST)
        assert_equal "unchanged", prepare("candidate", ".", @today)
        File.write("trivy-development-arm64.json", "{}")
        assert_match(/digest mismatch/, assert_raises(RuntimeError) { prepare("candidate", ".", @today) }.message)
        File.write(".trivyignore.yaml", "vulnerabilities:\n  - expired_at: #{@today}\n")
        assert_match(/expired scanner exception/, assert_raises(RuntimeError) { prepare("candidate", ".", @today) }.message)
      end
    end
  end
end
