package musanna

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The platform refuses a reference over 128 characters, and any refusal but 429
// is ignored here — so an over-long one would open tunnels that are never counted.
func TestReportUsage_ReferenceFitsThePlatformLimit(t *testing.T) {
	var got struct {
		Meter       string `json:"meter"`
		ReferenceID string `json:"referenceId"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
	}))
	defer srv.Close()

	if err := reportUsage(srv.URL, "key", "2026 1.2.3.4 http "+strings.Repeat("a", 300)); err != nil {
		t.Fatal(err)
	}
	if got.Meter != Meter || len(got.ReferenceID) != 128 || !strings.HasPrefix(got.ReferenceID, "2026 1.2.3.4 http a") {
		t.Errorf("got %+v (%d)", got, len(got.ReferenceID))
	}
}
