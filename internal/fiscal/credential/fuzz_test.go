package credential

import "testing"

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"format":"arca-fiscal-credential","version":1,"certificate_der":"","private_key_pkcs8_der":""}`))
	f.Add([]byte(`{"format":"arca-fiscal-credential","version":1,"version":1,"certificate_der":"AA==","private_key_pkcs8_der":"AA=="}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		material, err := Decode(data, Expected{}, Options{})
		if err == nil {
			material.Destroy()
		}
	})
}

func FuzzImportPEM(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n"))
	f.Add([]byte(""), []byte(""))
	f.Fuzz(func(t *testing.T, certificate, privateKey []byte) {
		material, err := Import(certificate, privateKey, Expected{}, Options{})
		if err == nil {
			material.Destroy()
		}
	})
}
