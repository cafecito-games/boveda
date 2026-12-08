# frozen_string_literal: true

# Copyright (c) 2026 Cafecito Games LLC
# SPDX-License-Identifier: MIT

require "tmpdir"
require_relative "release_helpers"

# Use minitest when present, with a zero-dependency stdlib fallback so tests
# run cleanly under Ruby 4.0+ and Homebrew Fastlane's isolated GEM_HOME.
begin
  require "minitest/autorun"
  TEST_BASE_CLASS = Minitest::Test
rescue LoadError
  module FallbackTest
    class AssertionError < StandardError; end

    class Test
      def self.inherited(subclass)
        (@subclasses ||= []) << subclass
      end

      def self.run_all!
        runs = 0
        failures = []
        (@subclasses || []).each do |klass|
          klass.instance_methods(false).grep(/\Atest_/).sort.each do |method_name|
            runs += 1
            begin
              klass.new.public_send(method_name)
              print "."
            rescue StandardError => e
              failures << ["#{klass}##{method_name}", e]
              print "F"
            end
          end
        end
        puts "\n#{runs} runs, #{failures.length} failures"
        failures.each do |name, err|
          warn "FAIL #{name}: #{err.class}: #{err.message}"
        end
        exit(failures.empty? ? 0 : 1)
      end

      def assert_equal(expected, actual, msg = nil)
        raise AssertionError, (msg || "expected #{expected.inspect}, got #{actual.inspect}") unless expected == actual
      end

      def assert_includes(collection, item, msg = nil)
        raise AssertionError, (msg || "expected #{collection.inspect} to include #{item.inspect}") unless collection.include?(item)
      end

      def refute(condition, msg = nil)
        raise AssertionError, (msg || "expected falsey value") if condition
      end

      def assert_raises(error_class)
        yield
        raise AssertionError, "expected #{error_class} to be raised, but nothing was raised"
      rescue error_class => e
        e
      end
    end
  end

  TEST_BASE_CLASS = FallbackTest::Test
  at_exit { FallbackTest::Test.run_all! if $!.nil? }
end

class BovedaFastlaneReleaseHelpersTest < TEST_BASE_CLASS
  BUNDLE_ID = "games.cafecito.platform.boveda"

  def test_accepts_minimum_and_newer_ios_sdks
    assert_equal Gem::Version.new("26.0"), BovedaFastlane.validate_ios_sdk!(
      sdk_version: "26.0\n",
      xcode_path: "/Applications/Xcode_26.app/Contents/Developer"
    )
    assert_equal Gem::Version.new("27.1"), BovedaFastlane.validate_ios_sdk!(
      sdk_version: "27.1",
      xcode_path: "/Applications/Xcode_27.app/Contents/Developer"
    )
  end

  def test_rejects_outdated_or_malformed_ios_sdk
    err = assert_raises(BovedaFastlane::UnsupportedIOSSDKError) do
      BovedaFastlane.validate_ios_sdk!(
        sdk_version: "18.5",
        xcode_path: "/Applications/Xcode_16.app/Contents/Developer"
      )
    end
    assert_includes err.message, "18.5"
    assert_includes err.message, "/Applications/Xcode_16.app/Contents/Developer"

    assert_raises(ArgumentError) do
      BovedaFastlane.validate_ios_sdk!(sdk_version: "", xcode_path: "/Applications/Xcode.app/Contents/Developer")
    end
    assert_raises(ArgumentError) do
      BovedaFastlane.validate_ios_sdk!(sdk_version: "not-a-sdk", xcode_path: "/Applications/Xcode.app/Contents/Developer")
    end
  end

  def test_resolve_marketing_version_strips_ios_and_v_prefixes_and_reads_project_yml
    Dir.mktmpdir do |dir|
      top_level_yml = File.join(dir, "project_top.yml")
      File.write(
        top_level_yml,
        <<~YAML
          name: Boveda
          settings:
            base:
              MARKETING_VERSION: 0.1.0
        YAML
      )

      target_level_yml = File.join(dir, "project_target.yml")
      File.write(
        target_level_yml,
        <<~YAML
          name: Boveda
          targets:
            Boveda:
              settings:
                base:
                  MARKETING_VERSION: "1.2.3"
        YAML
      )

      assert_equal "0.1.0", BovedaFastlane.resolve_marketing_version(env: {}, project_yml_path: top_level_yml)
      assert_equal "1.2.3", BovedaFastlane.resolve_marketing_version(env: {}, project_yml_path: target_level_yml)
      assert_equal "1.0.0", BovedaFastlane.resolve_marketing_version(explicit: "ios-1.0.0", env: {}, project_yml_path: top_level_yml)
      assert_equal "1.4.2", BovedaFastlane.resolve_marketing_version(env: { "VERSION" => "v1.4.2" }, project_yml_path: top_level_yml)
      assert_equal "2.0.0", BovedaFastlane.resolve_marketing_version(explicit: "ios-2.0.0", env: { "VERSION" => "1.0.0" }, project_yml_path: top_level_yml)
      assert_equal "3.1", BovedaFastlane.resolve_marketing_version(explicit: "3.1", env: {}, project_yml_path: top_level_yml)

      assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_marketing_version(explicit: "ios-v1.0.0", env: {}, project_yml_path: top_level_yml)
      end
      assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_marketing_version(explicit: "v0.1.0-rc1", env: {}, project_yml_path: top_level_yml)
      end
      assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_marketing_version(env: {}, project_yml_path: File.join(dir, "missing.yml"))
      end
    end

    repo_project_yml = File.expand_path("../project.yml", __dir__)
    if File.exist?(repo_project_yml)
      resolved = BovedaFastlane.resolve_marketing_version(env: {}, project_yml_path: repo_project_yml)
      assert_equal true, BovedaFastlane::MARKETING_VERSION_PATTERN.match?(resolved)
    end
  end

  def test_bump_marketing_version_increments_patch_minor_and_major
    assert_equal "1.0.1", BovedaFastlane.bump_marketing_version(current: "1.0.0", part: "patch")
    assert_equal "1.1.0", BovedaFastlane.bump_marketing_version(current: "1.0.4", part: "minor")
    assert_equal "2.0.0", BovedaFastlane.bump_marketing_version(current: "1.3.4", part: "major")
    assert_equal "1.2.1", BovedaFastlane.bump_marketing_version(current: "ios-1.2.0", part: :patch)
    assert_equal "2.0.0", BovedaFastlane.bump_marketing_version(current: "v1.5", part: "MAJOR")
    assert_equal "1.5.1", BovedaFastlane.bump_marketing_version(current: "1.5", part: "patch")

    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.bump_marketing_version(current: "1.0.0", part: "nightly")
    end
    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.bump_marketing_version(current: "not-a-version", part: "patch")
    end
  end

  def test_replace_marketing_version_in_text_preserves_formatting
    original = <<~YAML
      name: Boveda
      settings:
        base:
          MARKETING_VERSION: "1.0.0" # app version
          CURRENT_PROJECT_VERSION: 1
    YAML

    updated = BovedaFastlane.replace_marketing_version_in_text(content: original, new_version: "ios-1.1.0")
    assert_includes updated, 'MARKETING_VERSION: "1.1.0" # app version'
    assert_includes updated, "CURRENT_PROJECT_VERSION: 1"

    unquoted = "settings:\n  base:\n    MARKETING_VERSION: 0.1.0\n"
    assert_equal(
      "settings:\n  base:\n    MARKETING_VERSION: 0.2.0\n",
      BovedaFastlane.replace_marketing_version_in_text(content: unquoted, new_version: "0.2.0")
    )

    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.replace_marketing_version_in_text(content: "name: Boveda\n", new_version: "1.0.0")
    end
  end

  def test_next_build_number_falls_back_to_one_and_increments_monotonic
    assert_equal "1", BovedaFastlane.next_build_number(env: {}, latest_testflight_build: nil)
    assert_equal "1", BovedaFastlane.next_build_number(env: {}, latest_testflight_build: 0)
    assert_equal "42", BovedaFastlane.next_build_number(env: {}, latest_testflight_build: 41)
    assert_equal "99", BovedaFastlane.next_build_number(env: { "BUILD_NUMBER" => "99" }, latest_testflight_build: 41)
    assert_equal "7", BovedaFastlane.next_build_number(explicit: "7", env: { "BUILD_NUMBER" => "99" }, latest_testflight_build: 41)

    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.next_build_number(explicit: "0", env: {}, latest_testflight_build: 1)
    end
    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.next_build_number(env: { "BUILD_NUMBER" => "abc" }, latest_testflight_build: 1)
    end
  end

  def test_resolve_api_key_params_supports_json_p8_and_content
    Dir.mktmpdir do |dir|
      pem = "-----BEGIN PRIVATE KEY-----\nraw\n-----END PRIVATE KEY-----"
      ec_pem = "-----BEGIN EC PRIVATE KEY-----\necraw\n-----END EC PRIVATE KEY-----"
      json_pem_path = File.join(dir, "api_key.json")
      json_ec_pem_path = File.join(dir, "api_key_ec.json")
      json_b64_path = File.join(dir, "api_key_b64.json")
      json_bad_path = File.join(dir, "bad.json")
      json_missing_path = File.join(dir, "missing.json")
      p8_path = File.join(dir, "AuthKey_TEST123456.p8")

      File.write(
        json_pem_path,
        JSON.generate(
          {
            "key_id" => "JSONKEY123",
            "issuer_id" => "json-issuer-uuid",
            "key" => pem,
            "in_house" => false,
            "duration" => 1200
          }
        )
      )
      File.write(
        json_ec_pem_path,
        JSON.generate(
          {
            "key_id" => "JSONEC789",
            "issuer_id" => "json-ec-issuer-uuid",
            "key" => ec_pem
          }
        )
      )
      File.write(
        json_b64_path,
        JSON.generate(
          {
            "key_id" => "JSONKEY456",
            "issuer_id" => "json-issuer-uuid-2",
            "key" => "YmFzZTY0a2V5"
          }
        )
      )
      File.write(json_bad_path, "{not-json")
      File.write(json_missing_path, JSON.generate({ "key_id" => "ONLYID" }))
      File.write(p8_path, "#{pem}\n")

      assert_equal(
        {
          key_id: "JSONKEY123",
          issuer_id: "json-issuer-uuid",
          key_content: pem,
          is_key_content_base64: false,
          in_house: false,
          duration: 1200
        },
        BovedaFastlane.resolve_api_key_params(
          env: { "APP_STORE_CONNECT_API_KEY_PATH" => json_pem_path },
          ios_dir: dir
        )
      )

      assert_equal(
        {
          key_id: "JSONEC789",
          issuer_id: "json-ec-issuer-uuid",
          key_content: ec_pem,
          is_key_content_base64: false
        },
        BovedaFastlane.resolve_api_key_params(
          env: { "APP_STORE_CONNECT_API_KEY_PATH" => json_ec_pem_path },
          ios_dir: dir
        )
      )

      assert_equal(
        {
          key_id: "JSONKEY456",
          issuer_id: "json-issuer-uuid-2",
          key_content: "YmFzZTY0a2V5",
          is_key_content_base64: true
        },
        BovedaFastlane.resolve_api_key_params(
          env: { "APP_STORE_CONNECT_API_KEY_PATH" => json_b64_path },
          ios_dir: dir
        )
      )

      assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_api_key_params(
          env: { "APP_STORE_CONNECT_API_KEY_PATH" => json_bad_path },
          ios_dir: dir
        )
      end

      err = assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_api_key_params(
          env: { "APP_STORE_CONNECT_API_KEY_PATH" => json_missing_path },
          ios_dir: dir
        )
      end
      assert_includes err.message, "issuer_id"
      assert_includes err.message, "key"

      assert_equal(
        {
          key_id: "TEST123456",
          issuer_id: "issuer-uuid",
          key_filepath: p8_path
        },
        BovedaFastlane.resolve_api_key_params(
          env: {
            "APP_STORE_CONNECT_API_KEY_PATH" => p8_path,
            "APP_STORE_CONNECT_API_KEY_ID" => "TEST123456",
            "APP_STORE_CONNECT_API_KEY_ISSUER_ID" => "issuer-uuid"
          },
          ios_dir: dir
        )
      )

      assert_equal(
        {
          key_id: "TEST123456",
          issuer_id: "issuer-uuid",
          key_content: "YmFzZTY0a2V5",
          is_key_content_base64: true
        },
        BovedaFastlane.resolve_api_key_params(
          env: {
            "APP_STORE_CONNECT_API_KEY_ID" => "TEST123456",
            "APP_STORE_CONNECT_API_KEY_ISSUER_ID" => "issuer-uuid",
            "APP_STORE_CONNECT_API_KEY_CONTENT" => "YmFzZTY0a2V5"
          },
          ios_dir: dir
        )
      )

      assert_equal(
        {
          key_id: "TEST123456",
          issuer_id: "issuer-uuid",
          key_content: pem,
          is_key_content_base64: false
        },
        BovedaFastlane.resolve_api_key_params(
          env: {
            "APP_STORE_CONNECT_API_KEY_ID" => "TEST123456",
            "APP_STORE_CONNECT_API_KEY_ISSUER_ID" => "issuer-uuid",
            "APP_STORE_CONNECT_API_KEY_CONTENT" => pem
          },
          ios_dir: dir
        )
      )

      assert_equal(
        {
          key_id: "TEST123456",
          issuer_id: "issuer-uuid",
          key_content: ec_pem,
          is_key_content_base64: false
        },
        BovedaFastlane.resolve_api_key_params(
          env: {
            "APP_STORE_CONNECT_API_KEY_ID" => "TEST123456",
            "APP_STORE_CONNECT_API_KEY_ISSUER_ID" => "issuer-uuid",
            "APP_STORE_CONNECT_API_KEY_CONTENT" => ec_pem
          },
          ios_dir: dir
        )
      )

      assert_raises(BovedaFastlane::ConfigurationError) do
        BovedaFastlane.resolve_api_key_params(env: {}, ios_dir: dir)
      end
    end
  end

  def test_resolve_team_id_and_provisioning_profile
    assert_equal "TEAM123456", BovedaFastlane.resolve_team_id(
      bundle_id: BUNDLE_ID,
      env: { "APPLE_TEAM_ID" => "TEAM123456" }
    )
    assert_equal "MATCHTEAM1", BovedaFastlane.resolve_team_id(
      bundle_id: BUNDLE_ID,
      env: { "sigh_#{BUNDLE_ID}_appstore_team-id" => "MATCHTEAM1" }
    )
    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.resolve_team_id(bundle_id: BUNDLE_ID, env: {})
    end

    assert_equal "match AppStore #{BUNDLE_ID}", BovedaFastlane.resolve_provisioning_profile(
      bundle_id: BUNDLE_ID,
      env: {}
    )
    assert_equal "Custom Match Profile", BovedaFastlane.resolve_provisioning_profile(
      bundle_id: BUNDLE_ID,
      env: { "sigh_#{BUNDLE_ID}_appstore_profile-name" => "Custom Match Profile" }
    )
  end

  def test_upload_to_testflight_options_enforces_internal_only_distribution
    opts = BovedaFastlane.upload_to_testflight_options(
      ipa_path: "/tmp/Boveda.ipa",
      app_identifier: BUNDLE_ID
    )

    assert_equal "/tmp/Boveda.ipa", opts[:ipa]
    assert_equal BUNDLE_ID, opts[:app_identifier]
    assert_equal true, opts[:skip_waiting_for_build_processing]
    assert_equal false, opts[:distribute_external]
    assert_equal false, opts[:notify_external_testers]
    refute opts.key?(:groups), "internal-only uploads must never specify external TestFlight groups"
    refute opts.key?(:changelog), "changelog forces pilot to block waiting on Apple processing"
  end

  def test_parse_and_select_xcodebuild_scheme
    workspace_json = JSON.generate({ "workspace" => { "schemes" => ["BovedaCore", "BovedaKit-Package", "BovedaAPI"] } })
    schemes = BovedaFastlane.parse_xcodebuild_schemes(workspace_json)
    assert_equal "BovedaKit-Package", BovedaFastlane.select_xcodebuild_scheme(schemes: schemes, package_name: "BovedaKit")
    assert_equal "BovedaKit-Package", BovedaFastlane.select_xcodebuild_scheme(schemes: schemes)

    single_scheme_json = JSON.generate({ "project" => { "schemes" => ["BovedaDesign"] } })
    single_schemes = BovedaFastlane.parse_xcodebuild_schemes(single_scheme_json)
    assert_equal "BovedaDesign", BovedaFastlane.select_xcodebuild_scheme(schemes: single_schemes, package_name: "BovedaDesign")

    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.select_xcodebuild_scheme(schemes: [])
    end
    assert_raises(BovedaFastlane::ConfigurationError) do
      BovedaFastlane.parse_xcodebuild_schemes("{not-json")
    end
  end
end
