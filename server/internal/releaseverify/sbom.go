// Copyright (c) 2026 Cafecito Games LLC
// SPDX-License-Identifier: MIT

package releaseverify

import (
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"time"
)

const (
	SPDXVersion        = "SPDX-2.3"
	SPDXDataLicense    = "CC0-1.0"
	SPDXDocumentID     = "SPDXRef-DOCUMENT"
	SPDXBinaryPkgID    = "SPDXRef-Binary"
	spdxNoAssertion    = "NOASSERTION"
	spdxProjectLicense = "MIT"
)

var spdxIDSanitizer = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// SBOMOptions configures deterministic SPDX 2.3 JSON generation for a compiled binary.
type SBOMOptions struct {
	Policy    Policy
	Version   ReleaseVersion
	Commit    string
	Platform  PlatformSpec
	CreatedAt time.Time
}

// SPDXDocument represents an SPDX 2.3 JSON Software Bill of Materials.
type SPDXDocument struct {
	SPDXVersion       string             `json:"spdxVersion"`
	DataLicense       string             `json:"dataLicense"`
	SPDXID            string             `json:"SPDXID"`
	Name              string             `json:"name"`
	DocumentNamespace string             `json:"documentNamespace"`
	CreationInfo      SPDXCreationInfo   `json:"creationInfo"`
	Packages          []SPDXPackage      `json:"packages"`
	Relationships     []SPDXRelationship `json:"relationships"`
}

// SPDXCreationInfo describes who and what generated the SPDX document.
type SPDXCreationInfo struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

// SPDXPackage describes either the root compiled binary or a Go module dependency.
type SPDXPackage struct {
	Name             string            `json:"name"`
	SPDXID           string            `json:"SPDXID"`
	VersionInfo      string            `json:"versionInfo"`
	DownloadLocation string            `json:"downloadLocation"`
	FilesAnalyzed    bool              `json:"filesAnalyzed"`
	LicenseConcluded string            `json:"licenseConcluded"`
	LicenseDeclared  string            `json:"licenseDeclared"`
	Checksums        []SPDXChecksum    `json:"checksums,omitempty"`
	ExternalRefs     []SPDXExternalRef `json:"externalRefs,omitempty"`
	Comment          string            `json:"comment,omitempty"`
}

// SPDXChecksum holds an algorithm/digest pair on a package.
type SPDXChecksum struct {
	Algorithm     string `json:"algorithm"`
	ChecksumValue string `json:"checksumValue"`
}

// SPDXExternalRef attaches a package URL (PURL) to an SPDX package.
type SPDXExternalRef struct {
	ReferenceCategory string `json:"referenceCategory"`
	ReferenceType     string `json:"referenceType"`
	ReferenceLocator  string `json:"referenceLocator"`
}

// SPDXRelationship captures DESCRIBES and DEPENDS_ON links between SPDX elements.
type SPDXRelationship struct {
	SPDXElementID      string `json:"spdxElementId"`
	RelationshipType   string `json:"relationshipType"`
	RelatedSPDXElement string `json:"relatedSpdxElement"`
}

// GenerateBinarySBOM reads Go build metadata from binaryPath and emits a
// deterministic SPDX 2.3 JSON SBOM containing the binary's exact SHA-256 digest
// and all compiled Go module dependencies.
func GenerateBinarySBOM(binaryPath string, opts SBOMOptions) ([]byte, error) {
	info, err := buildinfo.ReadFile(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("read Go buildinfo from %q: %w", binaryPath, err)
	}
	digest, err := SHA256File(binaryPath)
	if err != nil {
		return nil, fmt.Errorf("hash binary %q: %w", binaryPath, err)
	}
	return GenerateBinarySBOMFromInfo(info, digest, opts)
}

// GenerateBinarySBOMFromInfo renders a deterministic SPDX 2.3 JSON SBOM from
// already-parsed Go build metadata and a binary SHA-256 digest.
func GenerateBinarySBOMFromInfo(info *debug.BuildInfo, binarySHA256 string, opts SBOMOptions) ([]byte, error) {
	if err := opts.Policy.Validate(); err != nil {
		return nil, err
	}
	if err := ValidateCommitSHA(opts.Commit); err != nil {
		return nil, err
	}
	if err := ValidateSHA256Hex(binarySHA256); err != nil {
		return nil, err
	}
	created := opts.CreatedAt.UTC()
	if created.IsZero() {
		created = time.Now().UTC()
	}

	subjectName := opts.Policy.RawBinarySubjectName(opts.Version.Version, opts.Platform)
	downloadURL := fmt.Sprintf(
		"%s/releases/download/%s/%s",
		opts.Policy.SourceRepositoryURI(),
		opts.Version.Tag,
		opts.Policy.ArchiveName(opts.Version.Version, opts.Platform),
	)

	goVersion := ""
	mainModulePath := ""
	if info != nil {
		goVersion = info.GoVersion
		mainModulePath = info.Main.Path
	}

	binaryPackage := SPDXPackage{
		Name:             subjectName,
		SPDXID:           SPDXBinaryPkgID,
		VersionInfo:      opts.Version.Version,
		DownloadLocation: downloadURL,
		FilesAnalyzed:    false,
		LicenseConcluded: spdxProjectLicense,
		LicenseDeclared:  spdxProjectLicense,
		Checksums: []SPDXChecksum{
			{
				Algorithm:     "SHA256",
				ChecksumValue: binarySHA256,
			},
		},
		Comment: fmt.Sprintf(
			"commit=%s platform=%s/%s go=%s module=%s",
			opts.Commit,
			opts.Platform.GOOS,
			opts.Platform.GOARCH,
			goVersion,
			mainModulePath,
		),
	}

	packages := []SPDXPackage{binaryPackage}
	relationships := []SPDXRelationship{
		{
			SPDXElementID:      SPDXDocumentID,
			RelationshipType:   "DESCRIBES",
			RelatedSPDXElement: SPDXBinaryPkgID,
		},
	}

	if info != nil && len(info.Deps) > 0 {
		deps := make([]*debug.Module, 0, len(info.Deps))
		for _, dep := range info.Deps {
			if dep == nil {
				continue
			}
			resolved := dep
			if dep.Replace != nil {
				resolved = dep.Replace
			}
			if resolved.Path == "" {
				continue
			}
			deps = append(deps, resolved)
		}
		sort.Slice(deps, func(i, j int) bool {
			if deps[i].Path != deps[j].Path {
				return deps[i].Path < deps[j].Path
			}
			return deps[i].Version < deps[j].Version
		})

		seenDepIDs := make(map[string]struct{}, len(deps))
		for index, dep := range deps {
			depID := fmt.Sprintf("SPDXRef-GoMod-%d-%s", index+1, sanitizeSPDXID(dep.Path))
			if _, exists := seenDepIDs[depID]; exists {
				continue
			}
			seenDepIDs[depID] = struct{}{}

			purl := fmt.Sprintf("pkg:golang/%s@%s", dep.Path, dep.Version)
			packages = append(packages, SPDXPackage{
				Name:             dep.Path,
				SPDXID:           depID,
				VersionInfo:      dep.Version,
				DownloadLocation: spdxNoAssertion,
				FilesAnalyzed:    false,
				LicenseConcluded: spdxNoAssertion,
				LicenseDeclared:  spdxNoAssertion,
				ExternalRefs: []SPDXExternalRef{
					{
						ReferenceCategory: "PACKAGE-MANAGER",
						ReferenceType:     "purl",
						ReferenceLocator:  purl,
					},
				},
			})
			relationships = append(relationships, SPDXRelationship{
				SPDXElementID:      SPDXBinaryPkgID,
				RelationshipType:   "DEPENDS_ON",
				RelatedSPDXElement: depID,
			})
		}
	}

	document := SPDXDocument{
		SPDXVersion:       SPDXVersion,
		DataLicense:       SPDXDataLicense,
		SPDXID:            SPDXDocumentID,
		Name:              subjectName,
		DocumentNamespace: fmt.Sprintf("%s/spdx/%s/%s/%s", opts.Policy.SourceRepositoryURI(), opts.Version.Tag, opts.Commit, subjectName),
		CreationInfo: SPDXCreationInfo{
			Created: created.Format(time.RFC3339),
			Creators: []string{
				"Tool: boveda-releasehelper",
				"Organization: Cafecito Games LLC",
			},
		},
		Packages:      packages,
		Relationships: relationships,
	}

	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal SPDX SBOM: %w", err)
	}
	encoded = append(encoded, '\n')
	return encoded, nil
}

// ValidateBinarySBOM parses an SPDX 2.3 JSON SBOM and verifies that it describes
// the exact binary SHA-256 digest, version, and subject name for platform.
func ValidateBinarySBOM(data []byte, policy Policy, expectedVersion string, platform PlatformSpec, expectedBinarySHA256 string) error {
	if err := ValidateSHA256Hex(expectedBinarySHA256); err != nil {
		return err
	}
	parsedVersion, err := ParseReleaseVersion(expectedVersion)
	if err != nil {
		return err
	}

	var document SPDXDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return fmt.Errorf("parse SPDX SBOM JSON: %w", err)
	}
	if document.SPDXVersion != SPDXVersion {
		return fmt.Errorf("unexpected spdxVersion %q (expected %q)", document.SPDXVersion, SPDXVersion)
	}
	if document.DataLicense != SPDXDataLicense {
		return fmt.Errorf("unexpected dataLicense %q (expected %q)", document.DataLicense, SPDXDataLicense)
	}
	if document.SPDXID != SPDXDocumentID {
		return fmt.Errorf("unexpected SPDXID %q (expected %q)", document.SPDXID, SPDXDocumentID)
	}

	expectedSubject := policy.RawBinarySubjectName(parsedVersion.Version, platform)
	for _, pkg := range document.Packages {
		if pkg.SPDXID != SPDXBinaryPkgID {
			continue
		}
		if pkg.Name != expectedSubject {
			return fmt.Errorf("SBOM binary package name %q does not match expected %q", pkg.Name, expectedSubject)
		}
		if pkg.VersionInfo != parsedVersion.Version {
			return fmt.Errorf("SBOM binary version %q does not match expected %q", pkg.VersionInfo, parsedVersion.Version)
		}
		for _, checksum := range pkg.Checksums {
			if strings.EqualFold(checksum.Algorithm, "SHA256") && checksum.ChecksumValue == expectedBinarySHA256 {
				return nil
			}
		}
		return fmt.Errorf("SBOM binary package does not contain expected SHA256 digest %s", expectedBinarySHA256)
	}
	return errors.New("SBOM does not contain root binary package SPDXRef-Binary")
}

func sanitizeSPDXID(value string) string {
	sanitized := spdxIDSanitizer.ReplaceAllString(value, "-")
	sanitized = strings.Trim(sanitized, "-")
	if sanitized == "" {
		return "dep"
	}
	return sanitized
}
