package types

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPendingConfirmationIsAnImmutableSnapshot(t *testing.T) {
	request := NewRegisterAuthRequest(&RegistrationData{Hostname: "tablet"})
	expiry := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	pending := PendingRegistrationConfirmation{UserID: 1, CSRF: "first", NodeExpiry: new(expiry)}
	request.SetPendingConfirmation(&pending)
	pending.UserID = 2
	*pending.NodeExpiry = expiry.Add(time.Hour)
	snapshot := request.PendingConfirmation()
	require.EqualValues(t, 1, snapshot.UserID)
	require.Equal(t, expiry, *snapshot.NodeExpiry)
	snapshot.CSRF = "changed"
	*snapshot.NodeExpiry = expiry.Add(2 * time.Hour)
	unchanged := request.PendingConfirmation()
	require.Equal(t, "first", unchanged.CSRF)
	require.Equal(t, expiry, *unchanged.NodeExpiry)
	request.SetPendingConfirmation(nil)
	require.Nil(t, request.PendingConfirmation())
}

func TestConcurrentPendingConfirmationSnapshotsAreConsistent(t *testing.T) {
	request := NewRegisterAuthRequest(&RegistrationData{Hostname: "tablet"})
	expiry := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	first := PendingRegistrationConfirmation{UserID: 1, CSRF: "first", NodeExpiry: new(expiry)}
	second := PendingRegistrationConfirmation{UserID: 2, CSRF: "second"}
	request.SetPendingConfirmation(&first)
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 1000 {
			request.SetPendingConfirmation(&first)
			request.SetPendingConfirmation(&second)
		}
	})
	wg.Go(func() {
		for range 1000 {
			snapshot := request.PendingConfirmation()
			require.True(t, snapshot.Equal(first) || snapshot.Equal(second), "snapshot fields must come from one authorization")
		}
	})
	wg.Wait()
}

func TestPendingConfirmationEqualityUsesExpiryValue(t *testing.T) {
	expiry := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	first := PendingRegistrationConfirmation{UserID: 1, CSRF: "first", NodeExpiry: new(expiry)}
	second := PendingRegistrationConfirmation{UserID: 1, CSRF: "first", NodeExpiry: new(expiry)}
	require.True(t, first.Equal(second))
	second.UserID = 2
	require.False(t, first.Equal(second))
	second = first
	second.CSRF = "second"
	require.False(t, first.Equal(second))
	second = first
	second.NodeExpiry = nil
	require.False(t, first.Equal(second))
	first.NodeExpiry = nil
	require.True(t, first.Equal(second))
	first.NodeExpiry = new(expiry)
	require.False(t, first.Equal(second))
	second = first
	second.NodeExpiry = new(expiry.Add(time.Hour))
	require.False(t, first.Equal(second))
}
