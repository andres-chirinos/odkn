package providers

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"testing/fstest"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

func TestInstitutionalProviders_OfflineSynthetic(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

	// 1. firmadigital.bo (synthetic CA + leaf cert expired today, valid at TSA time before expiry).
	caPub, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ADSIB Test Root CA"},
		NotBefore:             now.Add(-365 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafPub, leafPriv, _ := ed25519.GenerateKey(rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "GAMLP Secretaria Movilidad"},
		NotBefore:    now.Add(-48 * time.Hour),
		NotAfter:     now.Add(-1 * time.Hour), // Expired 1 hour ago!
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, _ := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafPub, caPriv)
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})

	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	pae := DSSEPAE(InTotoPayloadType, payload)
	envBytes, _ := json.Marshal(DSSEEnvelope{
		PayloadType: InTotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []DSSESignature{{KeyID: "gamlp", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(leafPriv, pae))}},
	})
	tsaBeforeExpiry := now.Add(-12 * time.Hour).Format(time.RFC3339)

	fdProv := &FirmaDigitalProvider{}
	trustFS := fstest.MapFS{"certs/gamlp.pem": &fstest.MapFile{Data: leafPEM}}
	fdCfg := &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{
		"firmadigital.bo": {Enabled: true, PublicKeys: []string{string(caPEM)}},
	}}

	// Valid when TSA timestamp precedes cert NotAfter.
	attr, err := fdProv.Verify(odkn.AttestationEntry{
		ProviderID: "firmadigital.bo", MediaType: MediaTypeDSSE, Envelope: envBytes, TSAToken: &tsaBeforeExpiry,
	}, trustFS, fdCfg, now)
	if err != nil || attr.Status != "valid" || attr.EntityType != "institution" {
		t.Fatalf("expected valid firmadigital with pre-expiry TSA, got attr=%+v err=%v", attr, err)
	}
	// Expired when no TSA is attached.
	if _, err := fdProv.Verify(odkn.AttestationEntry{
		ProviderID: "firmadigital.bo", MediaType: MediaTypeDSSE, Envelope: envBytes,
	}, trustFS, fdCfg, now); !errors.Is(err, ErrStatusExpired) {
		t.Fatalf("expected ErrStatusExpired without TSA, got %v", err)
	}

	// 2. oidcsession (vc+jwt valid + expired).
	idpPub, idpPriv, _ := ed25519.GenerateKey(rand.Reader)
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"vc+jwt"}`))
	clm := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"user@lapaz.bo","iss":"https://ciudadania.bo","iat":1796169600,"exp":1893456000}`))
	sig := base64.RawURLEncoding.EncodeToString(ed25519.Sign(idpPriv, []byte(hdr+"."+clm)))
	oidcProv := &OIDCSessionProvider{}
	oidcCfg := &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{
		"oidcsession": {Enabled: true, EntityType: "institution", PublicKeys: []string{"ed25519:" + hex.EncodeToString(idpPub)}},
	}}
	attr, err = oidcProv.Verify(odkn.AttestationEntry{
		ProviderID: "oidcsession", MediaType: MediaTypeVCJWT, JWT: hdr + "." + clm + "." + sig,
	}, trustFS, oidcCfg, now)
	if err != nil || attr.Status != "valid" || attr.SubjectID != "user@lapaz.bo" {
		t.Fatalf("expected valid oidcsession vc+jwt, got attr=%+v err=%v", attr, err)
	}

	// 3. did-webvh (active vs deactivated).
	didPub, didPriv, _ := ed25519.GenerateKey(rand.Reader)
	didEnv, _ := json.Marshal(DSSEEnvelope{
		PayloadType: InTotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []DSSESignature{{KeyID: "lapaz", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(didPriv, pae))}},
	})
	didFS := fstest.MapFS{
		"dids/lapaz.did.jsonl": &fstest.MapFile{
			Data: []byte(`{"versionId":"1","state":{"id":"did:webvh:abc:datos.lapaz.bo","verificationMethod":[{"id":"#k1","publicKeyHex":"` + hex.EncodeToString(didPub) + `"}]}}` + "\n"),
		},
	}
	didProv := &DIDWebVHProvider{}
	didCfg := &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{"did-webvh": {Enabled: true}}}
	if attr, err := didProv.Verify(odkn.AttestationEntry{ProviderID: "did-webvh", MediaType: MediaTypeDSSE, Envelope: didEnv}, didFS, didCfg, now); err != nil || attr.Status != "valid" {
		t.Fatalf("expected valid did-webvh, got attr=%+v err=%v", attr, err)
	}

	// 4. gittuflock (valid vs key_compromise).
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	devPub, devPriv, _ := ed25519.GenerateKey(rand.Reader)
	lockPayload, _ := json.Marshal(PolicyLockPayload{
		SchemaVersion: "0.3",
		RSLEntryID:    "rsl-1",
		CompiledAt:    now.Format(time.RFC3339),
		ExpiresAt:     now.Add(24 * time.Hour).Format(time.RFC3339),
		Rules: []struct {
			PathGlob  string   `json:"path_glob"`
			PubKeys   []string `json:"pubkeys"`
			Roles     []string `json:"roles"`
			Threshold int      `json:"threshold"`
		}{{PathGlob: "**", PubKeys: []string{"ed25519:" + hex.EncodeToString(devPub)}, Roles: []string{"concept_signer"}, Threshold: 1}},
	})
	lockPAE := DSSEPAE("application/vnd.odkn.policy-lock+json", lockPayload)
	lockBytes, _ := json.Marshal(DSSEEnvelope{
		PayloadType: "application/vnd.odkn.policy-lock+json",
		Payload:     base64.StdEncoding.EncodeToString(lockPayload),
		Signatures:  []DSSESignature{{KeyID: "root", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(rootPriv, lockPAE))}},
	})
	devEnv, _ := json.Marshal(DSSEEnvelope{
		PayloadType: InTotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []DSSESignature{{KeyID: "dev1", Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(devPriv, pae))}},
	})
	gittufFS := fstest.MapFS{"policy.lock.dsse.json": &fstest.MapFile{Data: lockBytes}}
	gittufCfg := &odkn.NodeTrustConfig{Providers: map[string]odkn.NodeProviderOverride{
		"gittuf": {Enabled: true, PublicKeys: []string{"ed25519:" + hex.EncodeToString(rootPub)}},
	}}
	gittufProv := &GittufLockProvider{}
	if attr, err := gittufProv.Verify(odkn.AttestationEntry{ProviderID: "gittuf", MediaType: MediaTypeDSSE, Envelope: devEnv}, gittufFS, gittufCfg, now); err != nil || attr.Status != "valid" {
		t.Fatalf("expected valid gittuflock, got attr=%+v err=%v", attr, err)
	}
}
