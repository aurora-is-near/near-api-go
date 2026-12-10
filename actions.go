package near

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"

	"github.com/aurora-is-near/near-api-go/utils"
	"github.com/near/borsh-go"
	"golang.org/x/crypto/sha3"
)

// NEP-461 discriminant prefixed to a delegate action before hashing: 2^30 + NEP-366.
const delegateActionDiscriminant uint32 = 1<<30 + 366

// ErrNestedDelegateAction is returned when a delegate action contains another delegate action.
var ErrNestedDelegateAction = errors.New("delegate action must not contain delegate actions")

// ErrInvalidDelegatePrivateKey is returned when the delegate action signing key is not a valid ed25519 private key.
var ErrInvalidDelegatePrivateKey = errors.New("invalid ed25519 private key length")

// ErrDelegatePublicKeyMismatch is returned when the signing key does not match the delegate action public key.
var ErrDelegatePublicKeyMismatch = errors.New("private key does not match delegate action public key")

// ErrUnsupportedAccessKeyType is returned when a universal state init holds a key that is not ed25519.
var ErrUnsupportedAccessKeyType = errors.New("universal state init access key must be ed25519")

// universalAccountIDEncoding is nearcore's lowercase Crockford base32: MSB first, last group zero-filled, no padding.
var universalAccountIDEncoding = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// DelegateActionHash returns the NEP-461 hash of the delegate action, which is what the sender signs.
func DelegateActionHash(delegateAction DelegateAction) ([]byte, error) {
	for _, action := range delegateAction.Actions {
		if action.Enum == ActionDelegate || action.Enum == ActionDelegateV2 {
			return nil, ErrNestedDelegateAction
		}
	}
	buf, err := borsh.Serialize(delegateAction)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, 4, 4+len(buf))
	binary.LittleEndian.PutUint32(msg, delegateActionDiscriminant)
	msg = append(msg, buf...)
	hash := sha256.Sum256(msg)
	return hash[:], nil
}

// SignDelegateAction signs the delegate action with privKey, producing a Delegate action a relayer can submit.
func SignDelegateAction(delegateAction DelegateAction, privKey ed25519.PrivateKey) (*SignedDelegateAction, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return nil, ErrInvalidDelegatePrivateKey
	}
	publicKey := privKey.Public().(ed25519.PublicKey)
	if delegateAction.PublicKey.KeyType != utils.ED25519 || !bytes.Equal(delegateAction.PublicKey.Data[:], publicKey) {
		return nil, ErrDelegatePublicKeyMismatch
	}
	hash, err := DelegateActionHash(delegateAction)
	if err != nil {
		return nil, err
	}
	sig, err := privKey.Sign(rand.Reader, hash, crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	signed := SignedDelegateAction{
		DelegateAction: delegateAction,
		Signature:      Signature{KeyType: utils.ED25519},
	}
	copy(signed.Signature.Data[:], sig)
	return &signed, nil
}

// DeriveDeterministicAccountID returns the `0s` account id defined by stateInit:
// "0s" followed by the hex-encoded last 20 bytes of keccak256(borsh(stateInit)).
func DeriveDeterministicAccountID(stateInit DeterministicAccountStateInit) (string, error) {
	buf, err := borsh.Serialize(stateInit)
	if err != nil {
		return "", err
	}
	hasher := sha3.NewLegacyKeccak256()
	hasher.Write(buf)
	hash := hasher.Sum(nil)
	return "0s" + hex.EncodeToString(hash[12:]), nil
}

// Raw returns the canonical borsh of the state init, the only encoding the protocol accepts:
// access keys are sorted bytewise and deduplicated, data keys are sorted by the encoder.
func (s UniversalAccountStateInit) Raw() ([]byte, error) {
	keys := slices.Clone(s.V1.AccessKeys)
	for _, key := range keys {
		if key.KeyType != utils.ED25519 {
			return nil, ErrUnsupportedAccessKeyType
		}
	}
	slices.SortFunc(keys, func(a, b utils.PublicKey) int {
		return bytes.Compare(a.Data[:], b.Data[:])
	})
	s.V1.AccessKeys = slices.Compact(keys)
	return borsh.Serialize(s)
}

// DeriveUniversalAccountID returns the `0u` account id defined by rawStateInit:
// "0u" followed by the Crockford base32 of sha3-256(rawStateInit).
// The id commits to these exact bytes, so pass the output of UniversalAccountStateInit.Raw.
func DeriveUniversalAccountID(rawStateInit []byte) string {
	return encodeUniversalAccountID(sha3.Sum256(rawStateInit))
}

func encodeUniversalAccountID(hash [32]byte) string {
	return "0u" + universalAccountIDEncoding.EncodeToString(hash[:])
}
