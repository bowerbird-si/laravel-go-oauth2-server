package oauth2server

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"hash"
	"strings"
)

var (
	oidPBES2        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA1     = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}
	oidTripleDESCBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

const maxPBES2Iterations = 10_000_000

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int
	PRF        pkix.AlgorithmIdentifier
}

func derSequence(der []byte) ([]byte, bool) {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	return raw.Bytes, err == nil && len(rest) == 0 && raw.Class == asn1.ClassUniversal &&
		raw.Tag == asn1.TagSequence && raw.IsCompound
}

func parseAlgIdentifier(raw asn1.RawValue, id *pkix.AlgorithmIdentifier) bool {
	contents, ok := derSequence(raw.FullBytes)
	if !ok {
		return false
	}
	rest, err := asn1.Unmarshal(contents, &id.Algorithm)
	if err != nil {
		return false
	}
	if len(rest) > 0 {
		rest, err = asn1.Unmarshal(rest, &id.Parameters)
	}
	return err == nil && len(rest) == 0
}

func parsePBKDF2Params(der []byte) (pbkdf2Params, bool) {
	var params pbkdf2Params
	contents, ok := derSequence(der)
	if !ok {
		return params, false
	}
	rest, err := asn1.Unmarshal(contents, &params.Salt)
	if err != nil {
		return params, false
	}
	rest, err = asn1.Unmarshal(rest, &params.Iterations)
	if err != nil {
		return params, false
	}
	if len(rest) > 0 && rest[0] == asn1.TagInteger {
		rest, err = asn1.Unmarshal(rest, &params.KeyLength)
		if err != nil || params.KeyLength <= 0 {
			return params, false
		}
	}
	if len(rest) > 0 {
		var prf asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &prf)
		if err != nil || !parseAlgIdentifier(prf, &params.PRF) {
			return params, false
		}
	}
	return params, len(rest) == 0
}

func decryptPKCS8PBES2(der, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("passphrase is required for encrypted private key")
	}
	contents, ok := derSequence(der)
	if !ok {
		return nil, errors.New("invalid encrypted private key")
	}
	var algRaw asn1.RawValue
	rest, err := asn1.Unmarshal(contents, &algRaw)
	if err != nil {
		return nil, errors.New("invalid encrypted private key algorithm")
	}
	var encData []byte
	rest, err = asn1.Unmarshal(rest, &encData)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid encrypted private key payload")
	}

	var encAlg pkix.AlgorithmIdentifier
	if !parseAlgIdentifier(algRaw, &encAlg) || !encAlg.Algorithm.Equal(oidPBES2) {
		return nil, errors.New("unsupported encrypted private key scheme")
	}

	pbes2Contents, ok := derSequence(encAlg.Parameters.FullBytes)
	if !ok {
		return nil, errors.New("invalid PBES2 parameters")
	}
	var kdfRaw, cipherRaw asn1.RawValue
	rest, err = asn1.Unmarshal(pbes2Contents, &kdfRaw)
	if err != nil {
		return nil, errors.New("invalid PBES2 KDF")
	}
	rest, err = asn1.Unmarshal(rest, &cipherRaw)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid PBES2 cipher")
	}

	var kdfAlg, cipherAlg pkix.AlgorithmIdentifier
	if !parseAlgIdentifier(kdfRaw, &kdfAlg) || !kdfAlg.Algorithm.Equal(oidPBKDF2) {
		return nil, errors.New("unsupported PBES2 KDF")
	}
	if !parseAlgIdentifier(cipherRaw, &cipherAlg) {
		return nil, errors.New("invalid PBES2 cipher identifier")
	}

	kdf, ok := parsePBKDF2Params(kdfAlg.Parameters.FullBytes)
	if !ok || kdf.Iterations <= 0 || kdf.Iterations > maxPBES2Iterations || len(kdf.Salt) == 0 {
		return nil, errors.New("invalid PBKDF2 parameters")
	}

	prf, err := pbkdf2HashFunc(kdf.PRF)
	if err != nil {
		return nil, err
	}

	keyLen, newBlock, err := pbes2Cipher(cipherAlg.Algorithm)
	if err != nil {
		return nil, err
	}
	if kdf.KeyLength != 0 && kdf.KeyLength != keyLen {
		return nil, errors.New("PBKDF2 key length mismatch")
	}

	var iv []byte
	rest, err = asn1.Unmarshal(cipherAlg.Parameters.FullBytes, &iv)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid PBES2 IV")
	}

	derivedKey, err := pbkdf2.Key(prf, string(password), kdf.Salt, kdf.Iterations, keyLen)
	if err != nil {
		return nil, errors.New("failed to derive key")
	}

	block, err := newBlock(derivedKey)
	if err != nil {
		return nil, errors.New("failed to initialize cipher")
	}
	return decryptCBCUnpad(block, iv, encData)
}

func pbkdf2HashFunc(prf pkix.AlgorithmIdentifier) (func() hash.Hash, error) {
	if len(prf.Algorithm) == 0 || prf.Algorithm.Equal(oidHMACSHA1) {
		return sha1.New, nil
	}
	switch {
	case prf.Algorithm.Equal(oidHMACSHA256):
		return sha256.New, nil
	case prf.Algorithm.Equal(oidHMACSHA384):
		return sha512.New384, nil
	case prf.Algorithm.Equal(oidHMACSHA512):
		return sha512.New, nil
	default:
		return nil, errors.New("unsupported PBKDF2 PRF")
	}
}

func pbes2Cipher(oid asn1.ObjectIdentifier) (int, func([]byte) (cipher.Block, error), error) {
	switch {
	case oid.Equal(oidAES128CBC):
		return 16, aes.NewCipher, nil
	case oid.Equal(oidAES192CBC):
		return 24, aes.NewCipher, nil
	case oid.Equal(oidAES256CBC):
		return 32, aes.NewCipher, nil
	case oid.Equal(oidTripleDESCBC):
		return 24, des.NewTripleDESCipher, nil
	default:
		return 0, nil, errors.New("unsupported PBES2 cipher")
	}
}

func decryptCBCUnpad(block cipher.Block, iv, ciphertext []byte) ([]byte, error) {
	bs := block.BlockSize()
	if len(iv) != bs || len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, errors.New("invalid encrypted private key length")
	}
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)

	pad := int(plaintext[len(plaintext)-1])
	valid := subtle.ConstantTimeLessOrEq(1, pad) & subtle.ConstantTimeLessOrEq(pad, bs)
	if pad > bs {
		pad = bs
	}
	for i := 0; i < bs; i++ {
		inPad := subtle.ConstantTimeLessOrEq(bs-pad, i)
		eq := subtle.ConstantTimeByteEq(plaintext[len(plaintext)-bs+i], byte(pad))
		valid &= (1 ^ inPad) | eq
	}
	if valid != 1 {
		return nil, errors.New("invalid passphrase or corrupted encrypted private key")
	}
	return plaintext[:len(plaintext)-pad], nil
}

// decryptLegacyPEMBlock decrypts RFC 1423 / OpenSSL PEM-encrypted private keys
// (Proc-Type: 4,ENCRYPTED + DEK-Info) without calling deprecated x509.DecryptPEMBlock.
func decryptLegacyPEMBlock(block *pem.Block, password []byte) ([]byte, error) {
	if len(password) == 0 {
		return nil, errors.New("passphrase is required for encrypted PEM key")
	}
	dekInfo, ok := block.Headers["DEK-Info"]
	if !ok {
		return nil, errors.New("missing DEK-Info header in encrypted PEM block")
	}
	algName, ivHex, ok := strings.Cut(dekInfo, ",")
	if !ok {
		return nil, errors.New("malformed DEK-Info header")
	}
	iv, err := hex.DecodeString(strings.TrimSpace(ivHex))
	if err != nil || len(iv) < 8 {
		return nil, errors.New("invalid DEK-Info IV")
	}
	var keyLen int
	var newBlock func([]byte) (cipher.Block, error)
	switch strings.ToUpper(strings.TrimSpace(algName)) {
	case "AES-128-CBC":
		keyLen, newBlock = 16, aes.NewCipher
	case "AES-192-CBC":
		keyLen, newBlock = 24, aes.NewCipher
	case "AES-256-CBC":
		keyLen, newBlock = 32, aes.NewCipher
	case "DES-EDE3-CBC":
		keyLen, newBlock = 24, des.NewTripleDESCipher
	default:
		return nil, errors.New("unsupported legacy PEM cipher")
	}

	// OpenSSL EVP_BytesToKey with MD5 and the first 8 bytes of the IV as salt.
	salt := iv[:8]
	key := make([]byte, 0, keyLen)
	var prev []byte
	for len(key) < keyLen {
		h := md5.New()
		h.Write(prev)
		h.Write(password)
		h.Write(salt)
		prev = h.Sum(nil)
		key = append(key, prev...)
	}
	key = key[:keyLen]

	blk, err := newBlock(key)
	if err != nil {
		return nil, errors.New("failed to initialize legacy PEM cipher")
	}
	return decryptCBCUnpad(blk, iv, block.Bytes)
}
