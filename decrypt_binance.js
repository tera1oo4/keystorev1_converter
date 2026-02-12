const crypto = require('crypto');

function decryptKeystore(keystore, password) {
    const cryptoData = keystore.crypto || keystore.Crypto || keystore.cryptoData;
    if (!cryptoData) {
        throw new Error('Keystore does not contain crypto section');
    }

    const { ciphertext, cipherparams, cipher, kdf, kdfparams, mac } = cryptoData;
    const ciphertextBuffer = Buffer.from(ciphertext, 'hex');
    let derivedKey;

    if (kdf === 'pbkdf2') {
        const salt = Buffer.from(kdfparams.salt, 'hex');
        const iterations = kdfparams.c;
        const dklen = kdfparams.dklen;
        const prf = kdfparams.prf === 'hmac-sha256' ? 'sha256' : kdfparams.prf;
        derivedKey = crypto.pbkdf2Sync(password, salt, iterations, dklen, prf);
    } else if (kdf === 'scrypt') {
        const salt = Buffer.from(kdfparams.salt, 'hex');
        const n = kdfparams.n;
        const r = kdfparams.r;
        const p = kdfparams.p;
        const dklen = kdfparams.dklen;
        derivedKey = crypto.scryptSync(password, salt, dklen, { N: n, r: r, p: p });
    } else {
        throw new Error('Unsupported KDF: ' + kdf);
    }
    let calculatedMac;
    try {
        const macData = Buffer.concat([derivedKey.slice(16, 32), ciphertextBuffer]);
        if (kdf === 'pbkdf2') {
            // BinanceDex V1
            calculatedMac = crypto.createHash('sha512').update(macData).digest('hex');
        } else {
            // Ethereum V3 (Standard is Keccak-256, in Node it might be sha3-256)
            calculatedMac = crypto.createHash('sha3-256').update(macData).digest('hex');
        }
    } catch (e) {
    }

    if (calculatedMac && calculatedMac !== mac.toLowerCase()) {
        console.warn('WARNING: MAC verification failed. The password might be wrong.');
        console.warn('Attempting decryption anyway...');
    }

    const iv = Buffer.from(cipherparams.iv, 'hex');
    let decryptionKey = derivedKey;

    if (cipher === 'aes-128-ctr') {
        decryptionKey = derivedKey.slice(0, 16);
    } else if (cipher === 'aes-256-ctr') {
        decryptionKey = derivedKey.slice(0, 32);
    }

    const decipher = crypto.createDecipheriv(cipher, decryptionKey, iv);
    let decrypted = decipher.update(ciphertextBuffer);
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    return decrypted.toString('hex');
}

const myKeystore = {}; // json keystore
const FIXED_PASSWORD = ''; // password from keystore

try {
    const privateKey = decryptKeystore(myKeystore, FIXED_PASSWORD);
    console.log('Your Private Key (HEX):', privateKey);
} catch (err) {
    console.error('\nERROR:', err.message);
}
