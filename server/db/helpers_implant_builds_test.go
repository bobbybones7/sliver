package db

import (
	"errors"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/server/db/models"
	"github.com/gofrs/uuid"
)

func TestImplantBuildConfig(t *testing.T) {
	build := &models.ImplantBuild{ImplantConfigID: uuid.Must(uuid.NewV4())}
	existing := &clientpb.ImplantConfig{ID: build.ImplantConfigID.String()}

	got, err := implantBuildConfig(build, func(string) (*clientpb.ImplantConfig, error) {
		return existing, nil
	})
	if err != nil || got != existing {
		t.Fatalf("expected existing config, got %#v, %v", got, err)
	}

	got, err = implantBuildConfig(build, func(string) (*clientpb.ImplantConfig, error) {
		return nil, ErrRecordNotFound
	})
	if err != nil || got != nil {
		t.Fatalf("expected missing legacy config to be skipped, got %#v, %v", got, err)
	}

	wantErr := errors.New("database unavailable")
	_, err = implantBuildConfig(build, func(string) (*clientpb.ImplantConfig, error) {
		return nil, wantErr
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected non-NotFound error to be preserved, got %v", err)
	}
}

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
