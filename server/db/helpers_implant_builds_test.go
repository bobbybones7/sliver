package db

import (
	"errors"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/server/db/models"
)

func TestImplantBuildResourceID(t *testing.T) {
	build := &models.ImplantBuild{Name: "external-build", ImplantID: 42}
	existing := &clientpb.ResourceID{Name: build.Name, Value: 99}

	got, err := implantBuildResourceID(build, func(string) (*clientpb.ResourceID, error) {
		return existing, nil
	})
	if err != nil || got != existing {
		t.Fatalf("expected existing resource ID, got %#v, %v", got, err)
	}

	got, err = implantBuildResourceID(build, func(string) (*clientpb.ResourceID, error) {
		return nil, ErrRecordNotFound
	})
	if err != nil {
		t.Fatalf("expected legacy external build fallback, got %v", err)
	}
	if got.Name != build.Name || got.Value != build.ImplantID {
		t.Fatalf("unexpected fallback resource ID: %#v", got)
	}

	wantErr := errors.New("database unavailable")
	_, err = implantBuildResourceID(build, func(string) (*clientpb.ResourceID, error) {
		return nil, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected non-NotFound error to be preserved, got %v", err)
	}
}
