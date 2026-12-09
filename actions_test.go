package near

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/aurora-is-near/near-api-go/utils"
	"github.com/near/borsh-go"
)

// expected encodings are produced by borsh-serializing the same values with nearcore's near-primitives.
var actionVectors = map[string]string{
	"CreateAccount":                 "00",
	"AddKeyFullAccess":              "05000909090909090909090909090909090909090909090909090909090909090909000000000000000001",
	"AddKeyFunctionCallNoAllowance": "050009090909090909090909090909090909090909090909090909090909090909090000000000000000000006000000632e6e65617201000000010000006d",
	"AddGasKeyFullAccess":           "05000909090909090909090909090909090909090909090909090909090909090909000000000000000003000000000000000000000000000000000300",
	"AddGasKeyFunctionCall":         "050009090909090909090909090909090909090909090909090909090909090909090000000000000000020a0000000000000000000000000000000400016400000000000000000000000000000006000000632e6e65617201000000010000006d",
	"Delegate":                      "080a000000616c6963652e6e65617208000000626f622e6e6561720100000003010000000000000000000000000000002a0000000000000064000000000000000009090909090909090909090909090909090909090909090909090909090909090003030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303",
	"DelegateActionHash":            "c10c3c7ee55bc633f02cbf50bacc87b06ef3e0014f929263acc922557cd3d04d",
	"DelegateV2":                    "0e000a000000616c6963652e6e65617208000000626f622e6e656172010000000301000000000000000000000000000000010100000000000000020064000000000000000009090909090909090909090909090909090909090909090909090909090909090003030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303",
	"DeployGlobalContract":          "090300000001020301",
	"DeterministicAccountID":        "0se5662841598644bb0b8f01bacf80cef79b83c925",
	"DeterministicStateInit":        "0b00010b000000676c6f62616c2e6e656172030000000100000061010000003102000000616202000000ff0001000000620100000032000000a1edccce1bc2d3000000000000",
	"TransferToGasKey":              "0c00090909090909090909090909090909090909090909090909090909090909090905000000000000000000000000000000",
	"UniversalStateInit":            "0f0300000001020307000000000000000000000000000000",
	"UseGlobalContractAccountID":    "0a010b000000676c6f62616c2e6e656172",
	"UseGlobalContractCodeHash":     "0a000707070707070707070707070707070707070707070707070707070707070707",
	"WithdrawFromGasKey":            "0d00090909090909090909090909090909090909090909090909090909090909090906000000000000000000000000000000",
}

func testPublicKey() utils.PublicKey {
	var pk utils.PublicKey
	pk.KeyType = utils.ED25519
	for i := range pk.Data {
		pk.Data[i] = 9
	}
	return pk
}

func testSignature() Signature {
	sig := Signature{KeyType: utils.ED25519}
	for i := range sig.Data {
		sig.Data[i] = 3
	}
	return sig
}

func testStateInit() DeterministicAccountStateInit {
	return NewDeterministicAccountStateInit(GlobalContractByAccountID("global.near"), map[string][]byte{
		"b":  []byte("2"),
		"a":  []byte("1"),
		"ab": {0xff, 0x00},
	})
}

func testDelegateAction() DelegateAction {
	return DelegateAction{
		SenderID:       "alice.near",
		ReceiverID:     "bob.near",
		Actions:        []Action{{Enum: ActionTransfer, Transfer: Transfer{Deposit: *big.NewInt(1)}}},
		Nonce:          42,
		MaxBlockHeight: 100,
		PublicKey:      testPublicKey(),
	}
}

func testActions() map[string]Action {
	var codeHash [32]byte
	for i := range codeHash {
		codeHash[i] = 7
	}
	oneNear, _ := new(big.Int).SetString("1000000000000000000000000", 10)
	delegateV2 := testDelegateAction()

	return map[string]Action{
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
		"DeployGlobalContract": {
			Enum: ActionDeployGlobalContract,
			DeployGlobalContract: DeployGlobalContract{
				Code:       []byte{1, 2, 3},
				DeployMode: GlobalContractDeployModeAccountID,
			},
		},
		"UseGlobalContractCodeHash": {
			Enum:              ActionUseGlobalContract,
			UseGlobalContract: UseGlobalContract{ContractIdentifier: GlobalContractByCodeHash(codeHash)},
		},
		"UseGlobalContractAccountID": {
			Enum:              ActionUseGlobalContract,
			UseGlobalContract: UseGlobalContract{ContractIdentifier: GlobalContractByAccountID("global.near")},
		},
		"DeterministicStateInit": {
			Enum: ActionDeterministicStateInit,
			DeterministicStateInit: DeterministicStateInit{
				StateInit: testStateInit(),
				Deposit:   *oneNear,
			},
		},
		"TransferToGasKey": {
			Enum:             ActionTransferToGasKey,
			TransferToGasKey: TransferToGasKey{PublicKey: testPublicKey(), Deposit: *big.NewInt(5)},
		},
		"WithdrawFromGasKey": {
			Enum:               ActionWithdrawFromGasKey,
			WithdrawFromGasKey: WithdrawFromGasKey{PublicKey: testPublicKey(), Amount: *big.NewInt(6)},
		},
		"UniversalStateInit": {
			Enum:               ActionUniversalStateInit,
			UniversalStateInit: UniversalStateInit{StateInit: []byte{1, 2, 3}, Deposit: *big.NewInt(7)},
		},
		"Delegate": {
			Enum:     ActionDelegate,
			Delegate: SignedDelegateAction{DelegateAction: testDelegateAction(), Signature: testSignature()},
		},
		"DelegateV2": {
			Enum: ActionDelegateV2,
			DelegateV2: VersionedSignedDelegateAction{
				DelegateAction: VersionedDelegateActionPayload{
					Enum: 0,
					V2: DelegateActionV2{
						SenderID:       delegateV2.SenderID,
						ReceiverID:     delegateV2.ReceiverID,
						Actions:        delegateV2.Actions,
						Nonce:          TransactionNonce{Enum: 1, GasKeyNonce: GasKeyNonce{Nonce: 1, NonceIndex: 2}},
						MaxBlockHeight: delegateV2.MaxBlockHeight,
						PublicKey:      delegateV2.PublicKey,
					},
				},
				Signature: testSignature(),
			},
		},
		"AddGasKeyFunctionCall": {
			Enum: ActionAddKey,
			AddKey: AddKey{
				PublicKey: testPublicKey(),
				AccessKey: AccessKey{
					Permission: AccessKeyPermission{
						Enum: 2,
						GasKeyFunctionCall: GasKeyFunctionCallPermission{
							GasKeyInfo: GasKeyInfo{Balance: *big.NewInt(10), NumNonces: 4},
							FunctionCall: FunctionCallPermission{
								Allowance:   big.NewInt(100),
								ReceiverId:  "c.near",
								MethodNames: []string{"m"},
							},
						},
					},
				},
			},
		},
		"AddGasKeyFullAccess": {
			Enum: ActionAddKey,
			AddKey: AddKey{
				PublicKey: testPublicKey(),
				AccessKey: AccessKey{
					Permission: AccessKeyPermission{
						Enum:             3,
						GasKeyFullAccess: GasKeyInfo{NumNonces: 3},
					},
				},
			},
		},
	}
}

func TestActionSerialization(t *testing.T) {
	for name, action := range testActions() {
		t.Run(name, func(t *testing.T) {
			expected, ok := actionVectors[name]
			if !ok {
				t.Fatalf("no expected encoding for %s", name)
			}
			buf, err := borsh.Serialize(action)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(buf); got != expected {
				t.Fatalf("encoding mismatch:\ngot:  %s\nwant: %s", got, expected)
			}

			// round trip must reproduce the same bytes
			var decoded Action
			if err := borsh.Deserialize(&decoded, buf); err != nil {
				t.Fatal(err)
			}
			reencoded, err := borsh.Serialize(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf, reencoded) {
				t.Fatalf("round trip mismatch:\ngot:  %x\nwant: %x", reencoded, buf)
			}
		})
	}
}

func TestDeriveDeterministicAccountID(t *testing.T) {
	accountID, err := DeriveDeterministicAccountID(testStateInit())
	if err != nil {
		t.Fatal(err)
	}
	if want := actionVectors["DeterministicAccountID"]; accountID != want {
		t.Fatalf("got %s, want %s", accountID, want)
	}
}

func TestDelegateActionHash(t *testing.T) {
	hash, err := DelegateActionHash(testDelegateAction())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(hash), actionVectors["DelegateActionHash"]; got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestSignDelegateAction(t *testing.T) {
	publicKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	delegateAction := testDelegateAction()
	delegateAction.PublicKey = utils.PublicKeyFromEd25519(publicKey)
	signed, err := SignDelegateAction(delegateAction, privKey)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := DelegateActionHash(delegateAction)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(publicKey, hash, signed.Signature.Data[:]) {
		t.Fatal("signature does not verify")
	}
}

func TestDelegateActionRejectsNested(t *testing.T) {
	nested := testDelegateAction()
	nested.Actions = append(nested.Actions, Action{Enum: ActionDelegate})
	if _, err := DelegateActionHash(nested); err != ErrNestedDelegateAction {
		t.Fatalf("got %v, want %v", err, ErrNestedDelegateAction)
	}
}

// nearcore core/primitives-core/src/universal_account_id.rs known-answer vectors.
func TestEncodeUniversalAccountID(t *testing.T) {
	var zeros, ones, sequence, sevens [32]byte
	for i := range 32 {
		ones[i] = 0xff
		sequence[i] = byte(i)
		sevens[i] = byte(7 * i)
	}
	cases := []struct {
		name string
		hash [32]byte
		want string
	}{
		{"zeros", zeros, "0u0000000000000000000000000000000000000000000000000000"},
		{"ones", ones, "0uzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzg"},
		{"sequence", sequence, "0u000g40r40m30e209185gr38e1w8124gk2gahc5rr34d1p70x3rfg"},
		{"sevens", sevens, "0u003gw58w4cn32e1z8s6n8pv2d5r7ezm5hj9sn8d8nyvbvh6btbcg"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := encodeUniversalAccountID(tc.hash); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDeriveUniversalAccountID(t *testing.T) {
	// nearcore core/primitives/src/universal_state_init_vectors.rs, the live mainnet wallet re-expressed as `0u`
	walletState, err := hex.DecodeString("01000000008565df94b8caab08f28cdd2ee014b800915741d4694fa840e50cca02ae5c6466" +
		"100e00000000000000000000000000000000000000000000")
	if err != nil {
		t.Fatal(err)
	}
	walletCode := GlobalContractByAccountID("0sb0d7ef4f935c6ef78e08ad03569767aaec4223a3")
	// nearcore core/primitives/src/utils.rs test_derive_universal_account_id, the `contract` vector
	contractCode := GlobalContractByCodeHash([32]byte(bytes.Repeat([]byte{0x22}, 32)))

	cases := []struct {
		name      string
		stateInit UniversalAccountStateInit
		wantRaw   string
		wantID    string
	}{
		{
			name:      "wallet",
			stateInit: NewUniversalAccountStateInit(&walletCode, map[string][]byte{"": walletState}, nil),
			wantRaw: "0001012a000000" +
				"307362306437656634663933356336656637386530386164303335363937363761616563343232336133" +
				"01000000000000003d000000" +
				"01000000008565df94b8caab08f28cdd2ee014b800915741d4694fa840e50cca02ae5c6466100e00000000000000000000000000000000000000000000" +
				"00000000",
			wantID: "0u4bfkw2qvgfzbf7zzkxykcppqymn0p2hbayjee3ygzrbhmmtyejx0",
		},
		{
			name:      "contract",
			stateInit: NewUniversalAccountStateInit(&contractCode, map[string][]byte{"key": []byte("value")}, nil),
			wantID:    "0uzvdgbyea2rd8ywx0kw3cg4vc0ez1x5fc2gyks4fdz9ae0xxvzan0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := tc.stateInit.Raw()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(raw); tc.wantRaw != "" && got != tc.wantRaw {
				t.Fatalf("raw mismatch:\ngot:  %s\nwant: %s", got, tc.wantRaw)
			}
			if got := DeriveUniversalAccountID(raw); got != tc.wantID {
				t.Fatalf("got %s, want %s", got, tc.wantID)
			}
		})
	}
}

func TestUniversalStateInitCanonicalKeys(t *testing.T) {
	key := func(fill byte) utils.PublicKey {
		return utils.PublicKey{KeyType: utils.ED25519, Data: [32]byte(bytes.Repeat([]byte{fill}, 32))}
	}

	raw, err := NewUniversalAccountStateInit(nil, nil, []utils.PublicKey{key(0x01)}).Raw()
	if err != nil {
		t.Fatal(err)
	}
	// V1, code: None, data: none, access_keys: 1, ED25519
	want := "00" + "00" + "00000000" + "01000000" + "00" + hex.EncodeToString(bytes.Repeat([]byte{0x01}, 32))
	if got := hex.EncodeToString(raw); got != want {
		t.Fatalf("raw mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	sorted, err := NewUniversalAccountStateInit(nil, nil, []utils.PublicKey{key(0x01), key(0x02), key(0x03)}).Raw()
	if err != nil {
		t.Fatal(err)
	}
	unsorted := []utils.PublicKey{key(0x03), key(0x01), key(0x03), key(0x02), key(0x01)}
	got, err := NewUniversalAccountStateInit(nil, nil, unsorted).Raw()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, sorted) {
		t.Fatalf("non-canonical keys:\ngot:  %x\nwant: %x", got, sorted)
	}
	if unsorted[0] != key(0x03) || len(unsorted) != 5 {
		t.Fatal("Raw must not reorder the caller's keys")
	}

	secp := []utils.PublicKey{key(0x01), {KeyType: 1}}
	if _, err := NewUniversalAccountStateInit(nil, nil, secp).Raw(); err != ErrUnsupportedAccessKeyType {
		t.Fatalf("got %v, want %v", err, ErrUnsupportedAccessKeyType)
	}
}
