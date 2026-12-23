// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"
)

var (
	oidFulcioIssuerV1            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioIssuerV2            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioBuildSignerURI      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 9}
	oidFulcioRunnerEnvironment   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioSourceRepositoryURI = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioSourceRepositorySHA = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidFulcioSourceRepositoryRef = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
)

// BundleCertificateClaims holds the Fulcio certificate identity fields parsed
// from a verified Sigstore bundle.
type BundleCertificateClaims struct {
	CertificateIdentity    string
	OIDCIssuer             string
	BuildSignerURI         string
	SourceRepositoryURI    string
	SourceRepositoryDigest string
	SourceRepositoryRef    string
	RunnerEnvironment      string
}

type sigstoreBundleEnvelope struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate *struct {
			RawBytes string `json:"rawBytes"`
		} `json:"certificate"`
		X509CertificateChain *struct {
			Certificates []struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificates"`
		} `json:"x509CertificateChain"`
	} `json:"verificationMaterial"`
}

// ParseSigstoreBundleCertificate extracts the leaf X.509 certificate claims from
// a Sigstore JSON verification bundle (supporting both v0.3 and v0.1/v0.2 layouts).
func ParseSigstoreBundleCertificate(bundlePath string) (BundleCertificateClaims, error) {
	data, err := os.ReadFile(bundlePath)
	if err != nil {
		return BundleCertificateClaims{}, fmt.Errorf("read Sigstore bundle %q: %w", bundlePath, err)
	}
	return ParseSigstoreBundleCertificateBytes(data)
}

// ParseSigstoreBundleCertificateBytes extracts the leaf X.509 certificate claims
// from raw Sigstore JSON bundle bytes.
func ParseSigstoreBundleCertificateBytes(data []byte) (BundleCertificateClaims, error) {
	var envelope sigstoreBundleEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return BundleCertificateClaims{}, fmt.Errorf("parse Sigstore bundle JSON: %w", err)
	}

	var encodedCert string
	if envelope.VerificationMaterial.Certificate != nil && envelope.VerificationMaterial.Certificate.RawBytes != "" {
		encodedCert = envelope.VerificationMaterial.Certificate.RawBytes
	} else if envelope.VerificationMaterial.X509CertificateChain != nil && len(envelope.VerificationMaterial.X509CertificateChain.Certificates) > 0 {
		encodedCert = envelope.VerificationMaterial.X509CertificateChain.Certificates[0].RawBytes
	}
	if encodedCert == "" {
		return BundleCertificateClaims{}, errors.New("sigstore bundle is missing embedded X.509 signing certificate")
	}

	derBytes, err := base64.StdEncoding.DecodeString(encodedCert)
	if err != nil {
		return BundleCertificateClaims{}, fmt.Errorf("decode base64 signing certificate: %w", err)
	}
	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return BundleCertificateClaims{}, fmt.Errorf("parse X.509 signing certificate: %w", err)
	}

	claims := BundleCertificateClaims{}
	if len(cert.URIs) > 0 && cert.URIs[0] != nil {
		claims.CertificateIdentity = cert.URIs[0].String()
	}

	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidFulcioIssuerV2):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.OIDCIssuer = value
			}
		case ext.Id.Equal(oidFulcioIssuerV1):
			if claims.OIDCIssuer == "" {
				if value, ok := parseASN1String(ext.Value, true); ok {
					claims.OIDCIssuer = value
				}
			}
		case ext.Id.Equal(oidFulcioBuildSignerURI):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.BuildSignerURI = value
			}
		case ext.Id.Equal(oidFulcioSourceRepositoryURI):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.SourceRepositoryURI = value
			}
		case ext.Id.Equal(oidFulcioSourceRepositorySHA):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.SourceRepositoryDigest = value
			}
		case ext.Id.Equal(oidFulcioSourceRepositoryRef):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.SourceRepositoryRef = value
			}
		case ext.Id.Equal(oidFulcioRunnerEnvironment):
			if value, ok := parseASN1String(ext.Value, false); ok {
				claims.RunnerEnvironment = value
			}
		}
	}

	return claims, nil
}

// ValidateBundleClaims enforces trusted policy and release commit constraints
// on certificate claims parsed from a Sigstore bundle.
func ValidateBundleClaims(claims BundleCertificateClaims, policy Policy, expectedCommit string) error {
	if err := policy.Validate(); err != nil {
		return err
	}
	if err := ValidateCommitSHA(expectedCommit); err != nil {
		return err
	}
	identityRegexp, err := policy.CompileCertificateIdentityRegexp()
	if err != nil {
		return err
	}

	if claims.CertificateIdentity == "" {
		return errors.New("sigstore signing certificate is missing SAN URI identity")
	}
	if !identityRegexp.MatchString(claims.CertificateIdentity) {
		return fmt.Errorf("sigstore signing certificate identity %q does not match trusted workflow pattern", claims.CertificateIdentity)
	}
	if claims.OIDCIssuer != policy.OIDCIssuer {
		return fmt.Errorf("sigstore signing certificate issuer %q does not match trusted issuer %q", claims.OIDCIssuer, policy.OIDCIssuer)
	}
	if claims.SourceRepositoryURI != policy.SourceRepositoryURI() {
		return fmt.Errorf("sigstore signing certificate repository %q does not match trusted repository %q", claims.SourceRepositoryURI, policy.SourceRepositoryURI())
	}
	if claims.SourceRepositoryDigest != expectedCommit {
		return fmt.Errorf("sigstore signing certificate commit %q does not match expected commit %q", claims.SourceRepositoryDigest, expectedCommit)
	}
	if claims.BuildSignerURI != "" && !identityRegexp.MatchString(claims.BuildSignerURI) {
		return fmt.Errorf("sigstore signing certificate buildSignerURI %q does not match trusted workflow pattern", claims.BuildSignerURI)
	}
	if claims.RunnerEnvironment != "" && claims.RunnerEnvironment != "github-hosted" {
		return fmt.Errorf("sigstore signing certificate runnerEnvironment %q is not github-hosted", claims.RunnerEnvironment)
	}
	return nil
}

// GHAttestationVerifyEntry mirrors the JSON array elements returned by
// `gh attestation verify --format json`.
type GHAttestationVerifyEntry struct {
	VerificationResult struct {
		Signature struct {
			Certificate struct {
				SubjectAlternativeName string `json:"subjectAlternativeName"`
				Issuer                 string `json:"issuer"`
				BuildSignerURI         string `json:"buildSignerURI"`
				SourceRepositoryURI    string `json:"sourceRepositoryURI"`
				SourceRepositoryDigest string `json:"sourceRepositoryDigest"`
				SourceRepositoryRef    string `json:"sourceRepositoryRef"`
				RunnerEnvironment      string `json:"runnerEnvironment"`
			} `json:"certificate"`
		} `json:"signature"`
		Statement struct {
			PredicateType string `json:"predicateType"`
			Subject       []struct {
				Name   string            `json:"name"`
				Digest map[string]string `json:"digest"`
			} `json:"subject"`
		} `json:"statement"`
	} `json:"verificationResult"`
}

// ValidateGHAttestationJSON verifies that the JSON output of `gh attestation verify`
// contains a verified attestation matching the trusted policy, commit SHA, and
// exact artifact SHA-256 digest.
func ValidateGHAttestationJSON(rawJSON []byte, policy Policy, expectedCommit, expectedArtifactSHA256 string) (string, error) {
	if err := policy.Validate(); err != nil {
		return "", err
	}
	if err := ValidateCommitSHA(expectedCommit); err != nil {
		return "", err
	}
	if err := ValidateSHA256Hex(expectedArtifactSHA256); err != nil {
		return "", err
	}
	identityRegexp, err := policy.CompileCertificateIdentityRegexp()
	if err != nil {
		return "", err
	}

	var entries []GHAttestationVerifyEntry
	if err := json.Unmarshal(rawJSON, &entries); err != nil {
		return "", fmt.Errorf("parse gh attestation verify JSON output: %w", err)
	}
	if len(entries) == 0 {
		return "", errors.New("gh attestation verify returned zero verified attestations")
	}

	var lastMismatch error
	for _, entry := range entries {
		cert := entry.VerificationResult.Signature.Certificate
		stmt := entry.VerificationResult.Statement

		if cert.Issuer != policy.OIDCIssuer {
			lastMismatch = fmt.Errorf("attestation issuer %q does not match %q", cert.Issuer, policy.OIDCIssuer)
			continue
		}
		if cert.SourceRepositoryURI != policy.SourceRepositoryURI() {
			lastMismatch = fmt.Errorf("attestation repository %q does not match %q", cert.SourceRepositoryURI, policy.SourceRepositoryURI())
			continue
		}
		if cert.SourceRepositoryDigest != expectedCommit {
			lastMismatch = fmt.Errorf("attestation source commit %q does not match %q", cert.SourceRepositoryDigest, expectedCommit)
			continue
		}
		signerIdentity := cert.BuildSignerURI
		if signerIdentity == "" {
			signerIdentity = cert.SubjectAlternativeName
		}
		if !identityRegexp.MatchString(signerIdentity) {
			lastMismatch = fmt.Errorf("attestation signer identity %q does not match trusted workflow pattern", signerIdentity)
			continue
		}
		if cert.RunnerEnvironment != "" && cert.RunnerEnvironment != "github-hosted" {
			lastMismatch = fmt.Errorf("attestation runner environment %q is not github-hosted", cert.RunnerEnvironment)
			continue
		}
		if stmt.PredicateType != policy.AttestationPredicateType {
			lastMismatch = fmt.Errorf("attestation predicateType %q does not match %q", stmt.PredicateType, policy.AttestationPredicateType)
			continue
		}

		matchedDigest := false
		for _, subject := range stmt.Subject {
			if strings.EqualFold(subject.Digest["sha256"], expectedArtifactSHA256) {
				matchedDigest = true
				break
			}
		}
		if !matchedDigest {
			lastMismatch = fmt.Errorf("attestation subjects do not include digest sha256:%s", expectedArtifactSHA256)
			continue
		}
		return signerIdentity, nil
	}

	if lastMismatch != nil {
		return "", lastMismatch
	}
	return "", errors.New("no verified attestation satisfied policy constraints")
}

func parseASN1String(raw []byte, allowRawUTF8 bool) (string, bool) {
	var parsed string
	if rest, err := asn1.Unmarshal(raw, &parsed); err == nil && len(rest) == 0 {
		return parsed, true
	}
	if allowRawUTF8 && utf8.Valid(raw) {
		return string(raw), true
	}
	return "", false
}
