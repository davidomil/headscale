package state

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

// This driver wrapper performs the real transaction operation, then loses its
// acknowledgment. The application cannot infer the server's outcome from it.
type lostTransactionResponsePool struct {
	*sql.DB
	commitError   error
	rollbackError error
	begins        atomic.Int32
}

func (p *lostTransactionResponsePool) BeginTx(ctx context.Context, options *sql.TxOptions) (gorm.ConnPool, error) {
	tx, err := p.DB.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	p.begins.Add(1)
	return &lostTransactionResponse{Tx: tx, commitError: p.commitError, rollbackError: p.rollbackError}, nil
}

type lostTransactionResponse struct {
	*sql.Tx
	commitError   error
	rollbackError error
}

func (tx *lostTransactionResponse) Commit() error {
	if err := tx.Tx.Commit(); err != nil {
		return err
	}
	return tx.commitError
}
func (tx *lostTransactionResponse) Rollback() error {
	return errors.Join(tx.Tx.Rollback(), tx.rollbackError)
}

func TestUncertainNodeCreateRetainsIPAndBlocksFurtherCreates(t *testing.T) {
	for _, operation := range []string{"commit", "rollback"} {
		t.Run(operation, func(t *testing.T) {
			cfg := persistTestConfig(t.TempDir() + "/headscale.sqlite")
			prefix := netip.MustParsePrefix("100.64.0.0/30")
			cfg.PrefixV4 = &prefix
			cfg.PrefixV6 = nil
			s, err := NewState(cfg)
			require.NoError(t, err)
			user := s.CreateUserForTest("transaction-user")
			nativePool := s.db.DB.Statement.ConnPool
			sqlDB, err := s.db.DB.DB()
			require.NoError(t, err)
			fault := errors.New("transaction acknowledgment lost")
			pool := &lostTransactionResponsePool{DB: sqlDB}
			if operation == "commit" {
				pool.commitError = fault
			} else {
				pool.rollbackError = fault
				require.NoError(t, s.db.DB.Callback().Create().Before("gorm:create").Register("fail_node_save", func(tx *gorm.DB) {
					if tx.Statement.Table == "nodes" {
						tx.AddError(errors.New("save rejected"))
					}
				}))
			}
			s.db.DB.Statement.ConnPool = pool
			defer func() { s.db.DB.Statement.ConnPool = nativePool; _ = s.Close() }()
			id, request, pending := pendingNamedRegistration(t, s, types.UserID(user.ID), key.NewMachine().Public())
			_, _, err = s.ConfirmNodeRegistration(id, request, pending, "tablet")
			createErr := err
			require.ErrorIs(t, createErr, fault)
			require.False(t, request.IsFinished())
			require.Zero(t, s.ListNodes().Len(), "uncertain database state must never be published")
			rows, err := s.db.ListNodes()
			require.NoError(t, err)
			if operation == "commit" {
				require.Len(t, rows, 1, "the real transaction committed despite its reported error")
				require.Equal(t, "tablet", rows[0].GivenName)
			} else {
				require.Empty(t, rows)
			}
			next, _, err := s.ipAlloc.Next()
			require.NoError(t, err)
			require.Equal(t, netip.MustParseAddr("100.64.0.2"), *next, "possibly committed .1 must remain reserved")
			require.ErrorIs(t, createErr, ErrNodeCreateUncertain)
			nextID, nextRequest, nextPending := pendingNamedRegistration(t, s, types.UserID(user.ID), key.NewMachine().Public())
			_, _, err = s.ConfirmNodeRegistration(nextID, nextRequest, nextPending, "other-tablet")
			require.ErrorIs(t, err, ErrNodeCreateUncertain)
			require.EqualValues(t, 1, pool.begins.Load(), "later creates must not reach the database")
		})
	}
}
