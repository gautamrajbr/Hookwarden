package verify

import (
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"
)

func TestVector(t *testing.T) {
	raw, err := os.ReadFile("../vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Secret  string            `json:"secret"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Now     int64             `json:"now"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, val := range v.Headers {
		h.Set(k, val)
	}
	now := time.Unix(v.Now, 0)
	if !Hookwarden(h, []byte(v.Body), v.Secret, now, 5*time.Minute) {
		t.Fatal("valid signature rejected")
	}
	if Hookwarden(h, []byte(v.Body+" "), v.Secret, now, 5*time.Minute) {
		t.Fatal("tampered body accepted")
	}
	if Hookwarden(h, []byte(v.Body), v.Secret, now.Add(time.Hour), 5*time.Minute) {
		t.Fatal("stale timestamp accepted")
	}
}
