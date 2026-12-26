package memory_test

import (
	"testing"

	"github.com/imohiyoko/iam/adapters/entitlements/memory"
	"github.com/imohiyoko/iam/adapters/entitlements/storetest"
	"github.com/imohiyoko/iam/entitlements"
)

func TestContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) entitlements.Store { return memory.New() })
}
