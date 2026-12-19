package security

import (
	"crypto/rand"
	"crypto/sha512"
	"errors"
)

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// SHA512Crypt is SHA512-CRYPT ("$6$salt$hash", 5000 rounds), the scheme Dovecot reads in
// /etc/dovecot/otono-users. It replaces `doveadm pw -p PASSWORD`: a password on a command
// line is readable by every local user in /proc while the command runs.
// Algorithm: Ulrich Drepper, "Unix crypt using SHA-256 and SHA-512".
func SHA512Crypt(password string) (string, error) {
	// The digest loop costs len(password) squared: a long password would hold root's CPU.
	if len(password) > 256 {
		return "", errors.New("password longer than 256 characters")
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", errors.New("no random salt")
	}
	salt := make([]byte, 16)
	for i, b := range raw {
		salt[i] = cryptAlphabet[int(b)%len(cryptAlphabet)]
	}
	return SHA512CryptSalt([]byte(password), salt), nil
}

// SHA512CryptSalt is the algorithm with a given salt (at most 16 characters) and 5000 rounds.
func SHA512CryptSalt(key, salt []byte) string {
	if len(salt) > 16 {
		salt = salt[:16]
	}
	b := sha512.New()
	b.Write(key)
	b.Write(salt)
	b.Write(key)
	sumB := b.Sum(nil)

	a := sha512.New()
	a.Write(key)
	a.Write(salt)
	for n := len(key); n > 0; n -= 64 {
		a.Write(sumB[:min(n, 64)])
	}
	for n := len(key); n > 0; n >>= 1 {
		if n&1 != 0 {
			a.Write(sumB)
		} else {
			a.Write(key)
		}
	}
	sumA := a.Sum(nil)

	dp := sha512.New()
	for range key {
		dp.Write(key)
	}
	sumDP := dp.Sum(nil)
	p := make([]byte, 0, len(key))
	for n := len(key); n > 0; n -= 64 {
		p = append(p, sumDP[:min(n, 64)]...)
	}

	ds := sha512.New()
	for i := 0; i < 16+int(sumA[0]); i++ {
		ds.Write(salt)
	}
	sumDS := ds.Sum(nil)
	s := make([]byte, 0, len(salt))
	for n := len(salt); n > 0; n -= 64 {
		s = append(s, sumDS[:min(n, 64)]...)
	}

	c := sumA
	for i := 0; i < 5000; i++ {
		h := sha512.New()
		if i&1 != 0 {
			h.Write(p)
		} else {
			h.Write(c)
		}
		if i%3 != 0 {
			h.Write(s)
		}
		if i%7 != 0 {
			h.Write(p)
		}
		if i&1 != 0 {
			h.Write(c)
		} else {
			h.Write(p)
		}
		c = h.Sum(nil)
	}

	out := []byte("$6$" + string(salt) + "$")
	enc := func(b2, b1, b0 byte, n int) {
		w := uint(b2)<<16 | uint(b1)<<8 | uint(b0)
		for ; n > 0; n-- {
			out = append(out, cryptAlphabet[w&0x3f])
			w >>= 6
		}
	}
	order := [][3]int{{0, 21, 42}, {22, 43, 1}, {44, 2, 23}, {3, 24, 45}, {25, 46, 4}, {47, 5, 26}, {6, 27, 48},
		{28, 49, 7}, {50, 8, 29}, {9, 30, 51}, {31, 52, 10}, {53, 11, 32}, {12, 33, 54}, {34, 55, 13}, {56, 14, 35},
		{15, 36, 57}, {37, 58, 16}, {59, 17, 38}, {18, 39, 60}, {40, 61, 19}, {62, 20, 41}}
	for _, o := range order {
		enc(c[o[0]], c[o[1]], c[o[2]], 4)
	}
	enc(0, 0, c[63], 2)
	return string(out)
}
