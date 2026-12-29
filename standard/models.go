// Package standard exports the ready-to-use models shared by Vigilia's storage
// adapters. Applications may embed or map these projections in custom models.
package standard

import "github.com/brustolin/vigilia"

type User = vigilia.User
type Account = vigilia.Account
type Session = vigilia.Session
type RefreshRecord = vigilia.RefreshRecord
type RecoveryRecord = vigilia.RecoveryRecord
type Grants = vigilia.Grants
