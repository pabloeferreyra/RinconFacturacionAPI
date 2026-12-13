package http

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOperationHandlerRequiresIdentity(t *testing.T) {
	h := NewOperationHandler(nil, nil)
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/operations"},
		{http.MethodGet, "/operations/00000000-0000-0000-0000-000000000001"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		if tc.method == http.MethodPost {
			h.CreateOperation(rec, req)
		} else {
			h.GetOperation(rec, req)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s status = %d; want 401", tc.method, tc.path, rec.Code)
		}
	}
}
