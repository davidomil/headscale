package db

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
)

func TestExplicitNameMigrationPreservesCopiedLegacyNodes(t *testing.T) {
	original := filepath.Join(t.TempDir(), "legacy.sqlite")
	cfg := &types.Config{Database: types.DatabaseConfig{Type: types.DatabaseSqlite, Sqlite: types.SqliteConfig{Path: original}}}
	database, err := NewHeadscaleDatabase(cfg)
	require.NoError(t, err)
	user := database.CreateUserForTest("migration-user")
	database.CreateRegisteredNodesForTest(user, 6, "migration-node")
	// Recreate the immediately preceding native schema, then migrate only a copy.
	require.NoError(t, database.DB.Exec("ALTER TABLE nodes DROP COLUMN given_name_explicit").Error)
	require.NoError(t, database.DB.Exec("DELETE FROM migrations WHERE id = ?", "202612010000-add-explicit-node-name").Error)
	var before []map[string]any
	require.NoError(t, database.DB.Raw("SELECT * FROM nodes ORDER BY id").Scan(&before).Error)
	require.Len(t, before, 6)
	require.NoError(t, database.Close())
	originalBytes, err := os.ReadFile(original)
	require.NoError(t, err)
	copied := filepath.Join(t.TempDir(), "copied.sqlite")
	require.NoError(t, os.WriteFile(copied, originalBytes, 0o600))
	cfg.Database.Sqlite.Path = copied
	migrated, err := NewHeadscaleDatabase(cfg)
	require.NoError(t, err)
	defer migrated.Close()
	var after []map[string]any
	require.NoError(t, migrated.DB.Raw("SELECT * FROM nodes ORDER BY id").Scan(&after).Error)
	for _, row := range after {
		require.Equal(t, false, row["given_name_explicit"])
		delete(row, "given_name_explicit")
	}
	require.Equal(t, before, after, "the migration may only add the default-false marker")
	var column struct {
		Name      string
		Type      string
		Notnull   int
		DfltValue string `gorm:"column:dflt_value"`
	}
	require.NoError(t, migrated.DB.Raw("SELECT name,type,\"notnull\",dflt_value FROM pragma_table_info('nodes') WHERE name='given_name_explicit'").Scan(&column).Error)
	require.Equal(t, "boolean", column.Type)
	require.Equal(t, 1, column.Notnull)
	require.Equal(t, "false", column.DfltValue)
	untouched, err := os.ReadFile(original)
	require.NoError(t, err)
	require.Equal(t, originalBytes, untouched)
}

func TestFailedDualStackAllocationDoesNotReserveIPv4(t *testing.T) {
	alloc, err := NewIPAllocator(nil, mpp("100.64.0.0/30"), mpp("fd7a:115c:a1e0::/128"), types.IPAllocationStrategySequential)
	require.NoError(t, err)
	before, err := alloc.usedIPs.IPSet()
	require.NoError(t, err)
	previous := alloc.prev4
	_, _, err = alloc.Next()
	require.ErrorIs(t, err, ErrCouldNotAllocateIP)
	after, err := alloc.usedIPs.IPSet()
	require.NoError(t, err)
	require.True(t, before.Equal(after), "failed allocation must release the earlier IPv4 reservation")
	require.Equal(t, previous, alloc.prev4)
}

func TestReleasedSequentialReservationCanBeAllocatedAgain(t *testing.T) {
	alloc, err := NewIPAllocator(nil, mpp("100.64.0.0/30"), nil, types.IPAllocationStrategySequential)
	require.NoError(t, err)
	first, _, err := alloc.Next()
	require.NoError(t, err)
	_, _, err = alloc.Next()
	require.NoError(t, err)
	alloc.FreeIPs([]netip.Addr{*first})
	again, _, err := alloc.Next()
	require.NoError(t, err)
	require.Equal(t, *first, *again, "failed creates must not consume sequential pool capacity")
	_, _, err = alloc.Next()
	require.ErrorIs(t, err, ErrCouldNotAllocateIP, "the other live reservation must never be reused")
}
