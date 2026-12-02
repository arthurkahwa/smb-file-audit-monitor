// Copy to credentials.js (gitignored) and fill in. login.yaml loads it via runScript.
output.krb = {
    user: '',
    realm: '',        // e.g. lab.local
    password: '',
    kdc: '',          // DC address for *.local realms; empty = DNS SRV discovery
}
