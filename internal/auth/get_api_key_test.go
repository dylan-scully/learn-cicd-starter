package auth

import (
	"errors"
	"net/http"
	"reflect"
	"testing"
)

func TestGetAPIKeyValid(t *testing.T) {
	testHeaders := http.Header{"Authorization": {"ApiKey JustSomeKey"}}
	expectedKey := "JustSomeKey"

	resKey, err := GetAPIKey(testHeaders)
	if err != nil {
		t.Fatalf("expected: no error, got: %v", err)
	}
	if !reflect.DeepEqual(expectedKey, resKey) {
		t.Fatalf("expected: %v, got: %v", expectedKey, resKey)
	}
}

func TestGetAPIKeyInvalid(t *testing.T) {
	testHeaders := http.Header{"Authorization": {"ApiKey"}}
	expectedKey := ""

	resKey, err := GetAPIKey(testHeaders)
	if err == nil {
		t.Fatalf("expected: %v, got: nil", ErrNoAuthHeaderIncluded)
	}
	if !reflect.DeepEqual(expectedKey, resKey) {
		t.Fatalf("expected: no key, got: %v", resKey)
	}

	testHeaders = http.Header{"Authorization": {"INVALIDDATA"}}
	resKey, err = GetAPIKey(testHeaders)
	if err == nil {
		t.Fatalf("expected: %v, got: nil", errors.New("malformed authorization header"))
	}
	if !reflect.DeepEqual(expectedKey, resKey) {
		t.Fatalf("expected: no key, got: %v", resKey)
	}
}
