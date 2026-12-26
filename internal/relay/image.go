package relay

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// OfficialImageRepo is the canonical public ghcr.io repository for gcpg-relay.
	OfficialImageRepo = "ghcr.io/ryboe/gcpg-relay"
	placeholderDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

// DefaultPinnedImage is the official digest-pinned ghcr.io image reference
// embedded in gcpg releases (overridable at build time via -ldflags).
var DefaultPinnedImage = OfficialImageRepo + "@" + placeholderDigest

// ImageResolution describes the container image selected for reconcile.
type ImageResolution struct {
	Image           string
	PreservedMirror bool
	Notice          string
}

// ValidateDigestPinnedImage validates that ref includes an immutable
// @sha256:<64-lowercase-hex> digest suffix and a valid repository prefix.
func ValidateDigestPinnedImage(ref string) error {
	if ref == "" {
		return errors.New("image reference cannot be empty")
	}
	if strings.ContainsAny(ref, " \t\r\n") {
		return fmt.Errorf("invalid image reference %q: must not contain whitespace", ref)
	}
	repoPart, digest, ok := strings.Cut(ref, "@")
	if !ok {
		return fmt.Errorf("image %q must be pinned by digest (<repo>@sha256:<64-hex>); mutable tags are not allowed", ref)
	}
	if repoPart == "" || !strings.Contains(repoPart, "/") {
		return fmt.Errorf("image %q must include a registry/repository path before @sha256:<digest>", ref)
	}
	if err := validateSHA256Digest(digest); err != nil {
		return fmt.Errorf("image %q has invalid digest: %w", ref, err)
	}
	return nil
}

func validateSHA256Digest(digest string) error {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return errors.New("expected sha256:<64-lowercase-hex>")
	}
	if digest == placeholderDigest {
		return errors.New("placeholder all-zero sha256 digest is not a valid container image digest")
	}
	for i := range len(hexPart) {
		c := hexPart[i]
		isDigit := c >= '0' && c <= '9'
		isHexLower := c >= 'a' && c <= 'f'
		if !isDigit && !isHexLower {
			return errors.New("digest must contain 64 lowercase hexadecimal characters")
		}
	}
	return nil
}

// ImageRepository returns the repository portion of ref (stripping @digest and :tag).
func ImageRepository(ref string) string {
	beforeDigest, _, _ := strings.Cut(ref, "@")
	lastSlash := strings.LastIndex(beforeDigest, "/")
	lastColon := strings.LastIndex(beforeDigest, ":")
	if lastColon > lastSlash {
		return beforeDigest[:lastColon]
	}
	return beforeDigest
}

// ImageDigest returns the "sha256:<hex>" digest of ref, or "" if unpinned.
func ImageDigest(ref string) string {
	_, digest, ok := strings.Cut(ref, "@")
	if !ok || validateSHA256Digest(digest) != nil {
		return ""
	}
	return digest
}

// IsOfficialImageRepo reports whether ref belongs to officialRepo.
func IsOfficialImageRepo(ref, officialRepo string) bool {
	return ImageRepository(ref) == officialRepo
}

// IsOfficialImageDevPlaceholder reports whether ref uses the unconfigured
// all-zero placeholder digest embedded in non-release dev builds.
func IsOfficialImageDevPlaceholder(ref string) bool {
	return strings.HasSuffix(ref, "@"+placeholderDigest)
}

// ResolveReconcileImage decides the target container image for `gcpg relay create`.
//   - If explicitImage != "": validate digest and use it.
//   - If creating new service (existingImage == ""): validate & use officialPinnedImage.
//   - If reconciling existing custom mirror without --image: preserve it when digest-pinned,
//     or fail clearly if unpinned.
//   - If reconciling existing official ghcr.io image without --image: upgrade to officialPinnedImage.
func ResolveReconcileImage(explicitImage, existingImage, officialPinnedImage, officialRepo string) (ImageResolution, error) {
	if explicitImage != "" {
		if err := ValidateDigestPinnedImage(explicitImage); err != nil {
			return ImageResolution{}, err
		}
		return ImageResolution{Image: explicitImage}, nil
	}

	if existingImage != "" && !IsOfficialImageRepo(existingImage, officialRepo) {
		if err := ValidateDigestPinnedImage(existingImage); err != nil {
			return ImageResolution{}, fmt.Errorf(
				"existing custom relay image %q is not digest-pinned; re-run with --image=<ref>@sha256:<64-hex>",
				existingImage,
			)
		}
		return ImageResolution{
			Image:           existingImage,
			PreservedMirror: true,
			Notice:          fmt.Sprintf("Preserving existing custom mirror image %s (pass --image=<new-ref> to update it)", existingImage),
		}, nil
	}

	if IsOfficialImageDevPlaceholder(officialPinnedImage) {
		return ImageResolution{}, errors.New("embedded default relay image digest is unset (dev build); pass --image=<repo>@sha256:<64-hex> or build with -ldflags=\"-X main.relayImage=<ref>@sha256:<64-hex>\"")
	}
	if err := ValidateDigestPinnedImage(officialPinnedImage); err != nil {
		return ImageResolution{}, fmt.Errorf("invalid embedded default relay image: %w", err)
	}
	return ImageResolution{Image: officialPinnedImage}, nil
}

// CompareDeployedImage evaluates whether deployedImage is digest-pinned,
// whether it uses a custom mirror repository, and whether its digest matches
// officialPinnedImage.
func CompareDeployedImage(deployedImage, officialPinnedImage, officialRepo string) (digestPinned, upToDate, customMirror bool) {
	digestPinned = ValidateDigestPinnedImage(deployedImage) == nil
	customMirror = deployedImage != "" && !IsOfficialImageRepo(deployedImage, officialRepo)
	wantDigest := ImageDigest(officialPinnedImage)
	gotDigest := ImageDigest(deployedImage)
	upToDate = digestPinned && wantDigest != "" && gotDigest == wantDigest
	return digestPinned, upToDate, customMirror
}
