/*
 * Dropbear - a SSH2 server
 *
 * TOTP (RFC 6238) second factor for password authentication.
 *
 * The client sends "password" immediately followed by the 6 digit TOTP code
 * as the SSH password. svr-authpasswd.c splits them, and this file verifies
 * the code against a per-user secret kept in DROPBEAR_TOTP_FILE.
 *
 * File format, one user per line (blank lines and lines starting with '#'
 * are ignored):
 *
 *   username:BASE32SECRET:0000000000
 *
 * The last field is the time step of the most recently accepted code, always
 * exactly 10 digits. It is updated in place after every successful login, so
 * a code can be used only once and a captured code can't be replayed.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE. */

#include "includes.h"
#include "dbutil.h"
#include "auth.h"

#if DROPBEAR_SVR_TOTP_AUTH

#define TOTP_STEP_SECS 30
#define TOTP_STATE_DIGITS 10
#define TOTP_MAX_KEY 64 /* the HMAC block size, longer keys would be hashed */
#define TOTP_FILE_MAXSIZE 65536

/* Decodes RFC 4648 base32, upper or lower case, optional '=' padding.
 * Returns DROPBEAR_SUCCESS and the key length in *outlen. */
static int base32_decode(const char *in, size_t inlen,
		unsigned char *out, size_t *outlen) {
	unsigned int acc = 0;
	int bits = 0;
	size_t i, n = 0;

	for (i = 0; i < inlen; i++) {
		char c = in[i];
		unsigned int v;
		if (c == '=') {
			break;
		} else if (c >= 'A' && c <= 'Z') {
			v = c - 'A';
		} else if (c >= 'a' && c <= 'z') {
			v = c - 'a';
		} else if (c >= '2' && c <= '7') {
			v = c - '2' + 26;
		} else {
			return DROPBEAR_FAILURE;
		}
		acc = (acc << 5) | v;
		bits += 5;
		if (bits >= 8) {
			bits -= 8;
			if (n >= TOTP_MAX_KEY) {
				return DROPBEAR_FAILURE;
			}
			out[n++] = (acc >> bits) & 0xff;
			acc &= (1u << bits) - 1;
		}
	}
	/* RFC 4226 wants at least 128 bits, accept down to 80 for old tokens */
	if (n < 10) {
		return DROPBEAR_FAILURE;
	}
	*outlen = n;
	return DROPBEAR_SUCCESS;
}

/* HMAC-SHA1 with a key of at most 64 bytes, done directly on the libtomcrypt
 * hash so sha1 doesn't have to be registered. */
static void hmac_sha1(const unsigned char *key, size_t keylen,
		const unsigned char *msg, size_t msglen,
		unsigned char out[SHA1_HASH_SIZE]) {
	unsigned char pad[64];
	unsigned char inner[SHA1_HASH_SIZE];
	hash_state md;
	size_t i;

	memset(pad, 0x36, sizeof(pad));
	for (i = 0; i < keylen; i++) {
		pad[i] ^= key[i];
	}
	sha1_init(&md);
	sha1_process(&md, pad, sizeof(pad));
	sha1_process(&md, msg, msglen);
	sha1_done(&md, inner);

	memset(pad, 0x5c, sizeof(pad));
	for (i = 0; i < keylen; i++) {
		pad[i] ^= key[i];
	}
	sha1_init(&md);
	sha1_process(&md, pad, sizeof(pad));
	sha1_process(&md, inner, sizeof(inner));
	sha1_done(&md, out);

	m_burn(pad, sizeof(pad));
	m_burn(inner, sizeof(inner));
}

/* RFC 4226 HOTP for the given counter, written as SVR_TOTP_DIGITS ascii digits
 * (not NUL terminated) */
static void hotp_digits(const unsigned char *key, size_t keylen,
		uint64_t counter, char out[SVR_TOTP_DIGITS]) {
	unsigned char msg[8];
	unsigned char h[SHA1_HASH_SIZE];
	unsigned int offset, bin, i;
	int d;

	for (i = 0; i < 8; i++) {
		msg[i] = (counter >> (8 * (7 - i))) & 0xff;
	}
	hmac_sha1(key, keylen, msg, sizeof(msg), h);
	offset = h[SHA1_HASH_SIZE - 1] & 0x0f;
	bin = ((unsigned int)(h[offset] & 0x7f) << 24)
		| ((unsigned int)h[offset + 1] << 16)
		| ((unsigned int)h[offset + 2] << 8)
		| (unsigned int)h[offset + 3];
	bin %= 1000000; /* SVR_TOTP_DIGITS is 6 */
	for (d = SVR_TOTP_DIGITS - 1; d >= 0; d--) {
		out[d] = '0' + (bin % 10);
		bin /= 10;
	}
	m_burn(h, sizeof(h));
}

/* Looks up the user in the buffer. Returns 1 and fills in the secret (as given
 * in the file), the last used step and the file offset of the 10 digit state
 * field, 0 if the user isn't listed, or -1 (logged) if the entry is
 * malformed. */
static int find_entry(const char *buf, size_t size, const char *user,
		const char **secret, size_t *secretlen,
		uint64_t *last, size_t *stateoff) {
	size_t userlen = strlen(user);
	size_t pos = 0;

	while (pos < size) {
		const char *line = buf + pos;
		size_t linelen = 0;
		const char *c1, *c2;
		size_t i;

		while (pos + linelen < size && line[linelen] != '\n') {
			linelen++;
		}
		pos += linelen + 1;

		if (linelen == 0 || line[0] == '#') {
			continue;
		}
		c1 = memchr(line, ':', linelen);
		if (c1 == NULL || (size_t)(c1 - line) != userlen
				|| memcmp(line, user, userlen) != 0) {
			continue;
		}
		c2 = memchr(c1 + 1, ':', linelen - (c1 + 1 - line));
		if (c2 == NULL) {
			goto malformed;
		}
		/* the state field runs to the end of the line, optional '\r' */
		*secret = c1 + 1;
		*secretlen = c2 - (c1 + 1);
		if (linelen > 0 && line[linelen - 1] == '\r') {
			linelen--;
		}
		if ((size_t)(line + linelen - (c2 + 1)) != TOTP_STATE_DIGITS) {
			goto malformed;
		}
		*last = 0;
		for (i = 0; i < TOTP_STATE_DIGITS; i++) {
			char c = c2[1 + i];
			if (c < '0' || c > '9') {
				goto malformed;
			}
			*last = *last * 10 + (c - '0');
		}
		*stateoff = (c2 + 1) - buf;
		return 1;
	}
	return 0;

malformed:
	dropbear_log(LOG_WARNING,
			"Malformed TOTP entry for '%s' in %s, needs user:BASE32SECRET:0000000000",
			user, DROPBEAR_TOTP_FILE);
	return -1;
}

/* Opens DROPBEAR_TOTP_FILE, takes the lock, checks it is safe and reads it.
 * On success the caller owns *fd (closing it drops the lock) and *buf
 * (burn and free it). On failure (logged) nothing is left open. */
static int totp_load(int *fd, char **buf, size_t *size) {
	struct stat st;
	struct flock lock;
	size_t got = 0;

	*fd = open(DROPBEAR_TOTP_FILE, O_RDWR
#ifdef O_NOFOLLOW
			| O_NOFOLLOW
#endif
			);
	if (*fd < 0) {
		dropbear_log(LOG_WARNING, "Can't open TOTP file %s: %s",
				DROPBEAR_TOTP_FILE, strerror(errno));
		return DROPBEAR_FAILURE;
	}

	memset(&lock, 0, sizeof(lock));
	lock.l_type = F_WRLCK;
	lock.l_whence = SEEK_SET;
	while (fcntl(*fd, F_SETLKW, &lock) < 0) {
		if (errno != EINTR) {
			dropbear_log(LOG_WARNING, "Can't lock TOTP file: %s", strerror(errno));
			goto fail;
		}
	}
	/* the secrets must not be readable or changeable by anyone else */
	if (fstat(*fd, &st) < 0 || !S_ISREG(st.st_mode)
			|| st.st_uid != geteuid()
			|| (st.st_mode & (S_IRWXG | S_IRWXO)) != 0
			|| st.st_size > TOTP_FILE_MAXSIZE) {
		dropbear_log(LOG_WARNING,
				"TOTP file %s must be a regular file owned by uid %d, mode 0600, under %d bytes",
				DROPBEAR_TOTP_FILE, (int)geteuid(), TOTP_FILE_MAXSIZE);
		goto fail;
	}

	*size = st.st_size;
	*buf = m_malloc(*size + 1);
	while (got < *size) {
		ssize_t r = read(*fd, *buf + got, *size - got);
		if (r < 0 && errno == EINTR) {
			continue;
		}
		if (r <= 0) {
			dropbear_log(LOG_WARNING, "Can't read TOTP file: %s", strerror(errno));
			m_burn(*buf, *size + 1);
			m_free(*buf);
			goto fail;
		}
		got += r;
	}
	return DROPBEAR_SUCCESS;

fail:
	close(*fd);
	return DROPBEAR_FAILURE;
}

/* Says whether the password of user has to be followed by a TOTP code:
 * SVR_TOTP_NEEDED if the user has an entry in the file, SVR_TOTP_NOT_NEEDED if
 * not and DROPBEAR_TOTP_REQUIRED is 0. Everything else, including a missing or
 * unsafe file, is SVR_TOTP_ERROR so a broken setup never lets anyone in
 * without a code. */
int svr_totp_state(const char *user) {
	int fd, found;
	char *buf = NULL;
	size_t size = 0;
	const char *secret;
	size_t secretlen, stateoff;
	uint64_t last;

	if (totp_load(&fd, &buf, &size) == DROPBEAR_FAILURE) {
		return SVR_TOTP_ERROR;
	}
	found = find_entry(buf, size, user, &secret, &secretlen, &last, &stateoff);
	m_burn(buf, size + 1);
	m_free(buf);
	close(fd);

	if (found < 0) {
		return SVR_TOTP_ERROR;
	}
	if (found > 0) {
		return SVR_TOTP_NEEDED;
	}
#if DROPBEAR_TOTP_REQUIRED
	dropbear_log(LOG_WARNING,
			"No TOTP secret for '%s', password login refused", user);
	return SVR_TOTP_ERROR;
#else
	return SVR_TOTP_NOT_NEEDED;
#endif
}

/* Checks the SVR_TOTP_DIGITS ascii digit code for user. If commit is set and
 * the code is good, the step is stored so it can't be used again. Pass commit
 * only when the password was right too, so a wrong password never burns a
 * valid code.
 * Returns DROPBEAR_SUCCESS if the code is valid. */
int svr_totp_check(const char *user, const char *code, int commit) {
	int ret = DROPBEAR_FAILURE;
	int fd;
	char *buf = NULL;
	size_t size = 0;
	const char *secret = NULL;
	size_t secretlen = 0, stateoff = 0, keylen = 0;
	uint64_t last = 0, cur, step, matched = 0;
	unsigned char key[TOTP_MAX_KEY];
	int i, found = 0;

	if (totp_load(&fd, &buf, &size) == DROPBEAR_FAILURE) {
		return DROPBEAR_FAILURE;
	}

	if (find_entry(buf, size, user, &secret, &secretlen, &last, &stateoff) != 1) {
		/* svr_totp_state() saw the entry a moment ago, so it was changed */
		goto out;
	}
	if (base32_decode(secret, secretlen, key, &keylen) == DROPBEAR_FAILURE) {
		dropbear_log(LOG_WARNING, "Bad TOTP secret for '%s' in %s",
				user, DROPBEAR_TOTP_FILE);
		goto out;
	}

	/* Try every step in the window without stopping early. A step is only
	 * good if it is newer than the last accepted one. */
	cur = (uint64_t)time(NULL) / TOTP_STEP_SECS;
	for (i = -DROPBEAR_TOTP_WINDOW; i <= DROPBEAR_TOTP_WINDOW; i++) {
		char cand[SVR_TOTP_DIGITS];
		int eq;
		step = cur + i;
		hotp_digits(key, keylen, step, cand);
		eq = (constant_time_memcmp(cand, code, SVR_TOTP_DIGITS) == 0)
			&& step > last;
		if (eq && !found) {
			found = 1;
			matched = step;
		}
	}
	if (!found) {
		goto out;
	}

	if (commit) {
		char state[TOTP_STATE_DIGITS + 1];
		snprintf(state, sizeof(state), "%0*llu", TOTP_STATE_DIGITS,
				(unsigned long long)matched);
		if (pwrite(fd, state, TOTP_STATE_DIGITS, stateoff) != TOTP_STATE_DIGITS) {
			/* can't record the use, so don't allow it */
			dropbear_log(LOG_WARNING, "Can't update TOTP file: %s", strerror(errno));
			goto out;
		}
	}
	ret = DROPBEAR_SUCCESS;

out:
	m_burn(buf, size + 1);
	m_free(buf);
	m_burn(key, sizeof(key));
	close(fd); /* also drops the lock */
	return ret;
}

#endif /* DROPBEAR_SVR_TOTP_AUTH */
