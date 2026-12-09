package near

import (
	"crypto/sha256"
	"testing"

	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/near/borsh-go"
)

// computeTransactionHash decodes and re-encodes the transaction, so any decoding bug changes the hash.
func TestComputeTransactionHash(t *testing.T) {
	cases := map[string]Action{
		"CreateAccount": {Enum: ActionCreateAccount},
		"AddKeyFullAccess": {
			Enum:   ActionAddKey,
			AddKey: AddKey{PublicKey: testPublicKey(), AccessKey: fullAccessKey()},
		},
		"AddKeyFunctionCallNoAllowance": {
			Enum: ActionAddKey,
			AddKey: AddKey{
				PublicKey: testPublicKey(),
				AccessKey: AccessKey{
					Permission: AccessKeyPermission{
						Enum:         0,
						FunctionCall: FunctionCallPermission{ReceiverId: "c.near", MethodNames: []string{"m"}},
					},
				},
			},
		},
	}
	for name, action := range cases {
		t.Run(name, func(t *testing.T) {
			signedTx := SignedTransaction{
				Transaction: Transaction{
					SignerID:   "alice.near",
					PublicKey:  testPublicKey(),
					Nonce:      1,
					ReceiverID: "bob.near",
					Actions:    []Action{action},
				},
				Signature: testSignature(),
			}
			signedTxBytes, err := borsh.Serialize(signedTx)
			if err != nil {
				t.Fatal(err)
			}
			txBytes, err := borsh.Serialize(signedTx.Transaction)
			if err != nil {
				t.Fatal(err)
			}
			hash := sha256.Sum256(txBytes)

			got, err := computeTransactionHash(signedTxBytes)
			if err != nil {
				t.Fatal(err)
			}
			if want := base58.Encode(hash[:]); got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		})
	}
}
