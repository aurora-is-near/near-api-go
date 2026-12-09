package near

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"math/big"

	"github.com/aurora-is-near/near-api-go/utils"
	"github.com/near/borsh-go"
)

// AccessKey encodes a NEAR access key.
type AccessKey struct {
	Nonce      uint64
	Permission AccessKeyPermission
}

// AccessKeyPermission encodes a NEAR access key permission.
type AccessKeyPermission struct {
	Enum               borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	FunctionCall       FunctionCallPermission
	FullAccess         FullAccess
	GasKeyFunctionCall GasKeyFunctionCallPermission
	GasKeyFullAccess   GasKeyInfo
}

// FullAccess is the unit variant of AccessKeyPermission granting full access to the account.
type FullAccess struct{}

// GasKeyInfo encodes the prepaid balance and the number of nonces of a gas key.
type GasKeyInfo struct {
	Balance   big.Int // u128
	NumNonces uint16
}

// GasKeyFunctionCallPermission encodes a gas key limited to function calls.
type GasKeyFunctionCallPermission struct {
	GasKeyInfo   GasKeyInfo
	FunctionCall FunctionCallPermission
}

// FunctionCallPermission encodes a NEAR function call permission (an access
// key permission).
type FunctionCallPermission struct {
	Allowance   *big.Int
	ReceiverId  string
	MethodNames []string
}

func fullAccessKey() AccessKey {
	return AccessKey{
		Nonce: 0,
		Permission: AccessKeyPermission{
			Enum: 1,
		},
	}
}

// A Transaction encodes a NEAR transaction.
type Transaction struct {
	SignerID   string
	PublicKey  utils.PublicKey
	Nonce      uint64
	ReceiverID string
	BlockHash  [32]byte
	Actions    []Action
}

// Action enum values, matching the variant indices of nearcore's Action.
const (
	ActionCreateAccount borsh.Enum = iota
	ActionDeployContract
	ActionFunctionCall
	ActionTransfer
	ActionStake
	ActionAddKey
	ActionDeleteKey
	ActionDeleteAccount
	ActionDelegate
	ActionDeployGlobalContract
	ActionUseGlobalContract
	ActionDeterministicStateInit
	ActionTransferToGasKey
	ActionWithdrawFromGasKey
	ActionDelegateV2
	ActionUniversalStateInit
)

// Action simulates an enum for Borsh encoding.
// Field order must match nearcore's Action variant indices.
type Action struct {
	Enum                   borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	CreateAccount          CreateAccount
	DeployContract         DeployContract
	FunctionCall           FunctionCall
	Transfer               Transfer
	Stake                  Stake
	AddKey                 AddKey
	DeleteKey              DeleteKey
	DeleteAccount          DeleteAccount
	Delegate               SignedDelegateAction
	DeployGlobalContract   DeployGlobalContract
	UseGlobalContract      UseGlobalContract
	DeterministicStateInit DeterministicStateInit
	TransferToGasKey       TransferToGasKey
	WithdrawFromGasKey     WithdrawFromGasKey
	DelegateV2             VersionedSignedDelegateAction
	UniversalStateInit     UniversalStateInit
}

// The CreateAccount action.
type CreateAccount struct{}

// The DeployContract action.
type DeployContract struct {
	Code []byte
}

// The FunctionCall action.
type FunctionCall struct {
	MethodName string
	Args       []byte
	Gas        uint64
	Deposit    big.Int // u128
}

// The Transfer action.
type Transfer struct {
	Deposit big.Int // u128
}

// The Stake action.
type Stake struct {
	Stake     big.Int // u128
	PublicKey utils.PublicKey
}

// The AddKey action.
type AddKey struct {
	PublicKey utils.PublicKey
	AccessKey AccessKey
}

// The DeleteKey action.
type DeleteKey struct {
	PublicKey utils.PublicKey
}

// The DeleteAccount action.
type DeleteAccount struct {
	BeneficiaryID string
}

// DelegateAction is the payload of a meta transaction (NEP-366), signed by SenderID
// and submitted to the chain by a relayer. Actions must not contain delegate actions.
type DelegateAction struct {
	SenderID       string
	ReceiverID     string
	Actions        []Action
	Nonce          uint64
	MaxBlockHeight uint64
	PublicKey      utils.PublicKey
}

// The SignedDelegateAction action (Delegate).
type SignedDelegateAction struct {
	DelegateAction DelegateAction
	Signature      Signature
}

// TransactionNonce encodes a nonce of an ordinary access key or a gas key.
type TransactionNonce struct {
	Enum        borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	Nonce       PlainNonce
	GasKeyNonce GasKeyNonce
}

// PlainNonce is a nonce of an ordinary access key.
type PlainNonce struct {
	Nonce uint64
}

// GasKeyNonce is a nonce of a gas key together with its nonce index.
type GasKeyNonce struct {
	Nonce      uint64
	NonceIndex uint16
}

// DelegateActionV2 is the payload of a meta transaction with gas key support.
type DelegateActionV2 struct {
	SenderID       string
	ReceiverID     string
	Actions        []Action
	Nonce          TransactionNonce
	MaxBlockHeight uint64
	PublicKey      utils.PublicKey
}

// VersionedDelegateActionPayload encodes a versioned delegate action payload.
type VersionedDelegateActionPayload struct {
	Enum borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	V2   DelegateActionV2
}

// The VersionedSignedDelegateAction action (DelegateV2).
// Note: nearcore rejects this action since protocol version 87, it is kept for wire compatibility.
type VersionedSignedDelegateAction struct {
	DelegateAction VersionedDelegateActionPayload
	Signature      Signature
}

// GlobalContractDeployMode defines how a global contract can be referenced.
type GlobalContractDeployMode uint8

const (
	// GlobalContractDeployModeCodeHash deploys an immutable contract referenced by its code hash.
	GlobalContractDeployModeCodeHash GlobalContractDeployMode = iota
	// GlobalContractDeployModeAccountID deploys a contract referenced by the owner account id,
	// which allows the owner to update it for all its users.
	GlobalContractDeployModeAccountID
)

// The DeployGlobalContract action.
type DeployGlobalContract struct {
	Code       []byte
	DeployMode GlobalContractDeployMode
}

// GlobalContractIdentifier references a global contract by code hash or by owner account id.
type GlobalContractIdentifier struct {
	Enum      borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	CodeHash  GlobalContractCodeHash
	AccountID GlobalContractAccountID
}

// GlobalContractCodeHash is the sha256 hash of a global contract code.
type GlobalContractCodeHash struct {
	Hash [32]byte
}

// GlobalContractAccountID is the account id a global contract was deployed under.
type GlobalContractAccountID struct {
	AccountID string
}

// GlobalContractByCodeHash returns an identifier of a global contract deployed under its code hash.
func GlobalContractByCodeHash(codeHash [32]byte) GlobalContractIdentifier {
	return GlobalContractIdentifier{
		Enum:     0,
		CodeHash: GlobalContractCodeHash{Hash: codeHash},
	}
}

// GlobalContractByAccountID returns an identifier of a global contract deployed under accountID.
func GlobalContractByAccountID(accountID string) GlobalContractIdentifier {
	return GlobalContractIdentifier{
		Enum:      1,
		AccountID: GlobalContractAccountID{AccountID: accountID},
	}
}

// The UseGlobalContract action.
type UseGlobalContract struct {
	ContractIdentifier GlobalContractIdentifier
}

// DeterministicAccountStateInit encodes the initial state of a deterministic (`0s`) account.
type DeterministicAccountStateInit struct {
	Enum borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	V1   DeterministicAccountStateInitV1
}

// DeterministicAccountStateInitV1 is the global contract and the initial storage of an account.
// Data keys are raw storage keys (a Go string holds arbitrary bytes).
type DeterministicAccountStateInitV1 struct {
	Code GlobalContractIdentifier
	Data map[string][]byte
}

// NewDeterministicAccountStateInit returns a V1 state init for the given global contract and storage.
func NewDeterministicAccountStateInit(code GlobalContractIdentifier, data map[string][]byte) DeterministicAccountStateInit {
	return DeterministicAccountStateInit{
		Enum: 0,
		V1: DeterministicAccountStateInitV1{
			Code: code,
			Data: data,
		},
	}
}

// The DeterministicStateInit action. The transaction receiver must be the account id
// derived from StateInit, see DeriveDeterministicAccountID.
type DeterministicStateInit struct {
	StateInit DeterministicAccountStateInit
	Deposit   big.Int // u128
}

// UniversalAccountStateInit encodes the initial state of a universal (`0u`) account.
// Raw returns its canonical bytes, which both DeriveUniversalAccountID and the UniversalStateInit action take.
type UniversalAccountStateInit struct {
	Enum borsh.Enum `borsh_enum:"true"` // treat struct as complex enum when serializing/deserializing
	V1   UniversalAccountStateInitV1
}

// UniversalAccountStateInitV1 is the global contract, the initial storage and the full-access keys of an account.
// Data keys are raw storage keys (a Go string holds arbitrary bytes).
type UniversalAccountStateInitV1 struct {
	Code       *GlobalContractIdentifier // nil for a key-only account
	Data       map[string][]byte
	AccessKeys []utils.PublicKey // ed25519 only, in any order
}

// NewUniversalAccountStateInit returns a V1 state init for the given global contract, storage and full-access keys.
func NewUniversalAccountStateInit(
	code *GlobalContractIdentifier,
	data map[string][]byte,
	accessKeys []utils.PublicKey,
) UniversalAccountStateInit {
	return UniversalAccountStateInit{
		Enum: 0,
		V1: UniversalAccountStateInitV1{
			Code:       code,
			Data:       data,
			AccessKeys: accessKeys,
		},
	}
}

// The TransferToGasKey action.
type TransferToGasKey struct {
	PublicKey utils.PublicKey
	Deposit   big.Int // u128
}

// The WithdrawFromGasKey action.
type WithdrawFromGasKey struct {
	PublicKey utils.PublicKey
	Amount    big.Int // u128
}

// The UniversalStateInit action. StateInit holds the borsh-serialized state init of a
// universal (`0u`) account exactly as the receiver id was derived from it.
type UniversalStateInit struct {
	StateInit []byte
	Deposit   big.Int // u128
}

// A Signature used for signing transaction.
type Signature struct {
	KeyType uint8
	Data    [64]byte
}

// SignedTransaction encodes signed transactions for NEAR.
type SignedTransaction struct {
	Transaction Transaction
	Signature   Signature
}

func createTransaction(
	signerID string,
	publicKey utils.PublicKey,
	receiverID string,
	nonce uint64,
	blockHash []byte,
	actions []Action,
) *Transaction {
	var tx Transaction
	tx.SignerID = signerID
	tx.PublicKey = publicKey
	tx.ReceiverID = receiverID
	tx.Nonce = nonce
	copy(tx.BlockHash[:], blockHash)
	tx.Actions = actions
	return &tx
}

func signTransactionObject(
	tx *Transaction,
	privKey ed25519.PrivateKey,
	accountID string,
) (txHash []byte, signedTx *SignedTransaction, err error) {
	buf, err := borsh.Serialize(*tx)
	if err != nil {
		return nil, nil, err
	}

	hash := sha256.Sum256(buf)

	sig, err := privKey.Sign(rand.Reader, hash[:], crypto.Hash(0))
	if err != nil {
		return nil, nil, err
	}

	var signature Signature
	signature.KeyType = utils.ED25519
	copy(signature.Data[:], sig)

	var stx SignedTransaction
	stx.Transaction = *tx
	stx.Signature = signature

	return hash[:], &stx, nil
}

func signTransaction(
	receiverID string,
	nonce uint64,
	actions []Action,
	blockHash []byte,
	publicKey ed25519.PublicKey,
	privKey ed25519.PrivateKey,
	accountID string,
) (txHash []byte, signedTx *SignedTransaction, err error) {
	// create transaction
	tx := createTransaction(accountID, utils.PublicKeyFromEd25519(publicKey),
		receiverID, nonce, blockHash, actions)

	// sign transaction object
	txHash, signedTx, err = signTransactionObject(tx, privKey, accountID)
	if err != nil {
		return nil, nil, err
	}
	return txHash, signedTx, nil
}
