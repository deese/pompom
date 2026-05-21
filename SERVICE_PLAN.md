# Port Knocking Service Specification (Server-Side)

This document describes the technical requirements to implement the endpoint on your server that will process secure "knocks" from the Android application.

## 1. Protocol and Endpoint

- **HTTP Method:** `POST`
- **Headers:**
  - `Content-Type: application/json`
- **Path:** Configurable (e.g., `/knock` or any custom path).

---

## 2. Payload Structure

The body of the POST request contains a JSON object with a single key `payload`, whose value is a Base64-encoded string:

```json
{
  "payload": "BASE64_STRING..."
}
```

### Internal Payload Structure (Decrypted)
Once decrypted, the payload content is a JSON string with the following fields:

```json
{
  "ip": "85.49.20.101",
  "timestamp": 1779303422000,
  "nonce": "b4e4e9a0-c121-419b-a010-0987654321ab"
}
```

- **`ip`**: The client's public IP address detected by the app.
- **`timestamp`**: UTC epoch timestamp in milliseconds when the knock was generated.
- **`nonce`**: A unique random identifier (UUID v4) generated for this request.

---

## 3. Cryptography (AES-256-GCM)

Symmetric encryption is performed using **AES-256-GCM**.

1. **Key Derivation:**
   - Take the plain-text secret passphrase configured in the application.
   - Hash it using **SHA-256** to obtain exactly 32 bytes (256 bits). This is the AES symmetric key.

2. **Message Unpacking:**
   When decoding the Base64 `payload` string, you will get a byte array with the following structure:
   - **Bytes 0 to 11 (first 12 bytes):** The Initialization Vector (IV / GCM nonce).
   - **Bytes 12 onwards:** The encrypted ciphertext followed by the 16-byte GCM **Authentication Tag** (usually appended automatically by the cipher at the end).

---

## 4. Server Validation Flow

When you receive a POST request on the knock endpoint:

1. **Decrypt the Payload:**
   - Extract the IV (first 12 bytes) and the ciphertext + tag.
   - Decrypt the contents using the derived symmetric key (SHA-256 of the passphrase).
   - If decryption fails (e.g., wrong key, corrupted data, or invalid GCM tag), respond immediately with `401 Unauthorized` or `403 Forbidden` and log the failed attempt. **Do not provide error details in the HTTP response.**

2. **Prevent Replay Attacks:**
   - **Timestamp Validation:** Compare the payload's `timestamp` with the server's current time. Reject the request if the difference is greater than a reasonable tolerance window (e.g., **60 seconds** or **2 minutes**). This prevents intercepted knocks from being replayed later.
   - **Nonce Validation:** Cache recently processed nonces (with a TTL equal to the timestamp tolerance window, e.g., 2 minutes). If the incoming nonce is already in the cache, reject the request.

3. **Verify the IP:**
   - You can use the IP address provided in the JSON (`ip`) or, preferably, the **TCP connection source IP** (`request.remote_ip`) to prevent IP spoofing. It is recommended to compare both: if they match, authorize access.

4. **Execute Action (Port Knocking):**
   - If validation succeeds, trigger a network firewall script or command to open the targeted port to the client's IP.
   - **Example with iptables:**
     ```bash
     iptables -I INPUT -p tcp -s <CLIENT_IP> --dport <TARGET_PORT> -j ACCEPT
     ```
   - It is highly recommended to automate the deletion of this temporary firewall rule after a brief period (e.g., 10 minutes or 1 hour).

---

## 5. Implementation Examples

### Option A: Python Server (Flask / FastAPI)

Requires `pycryptodome` (`pip install pycryptodome`):

```python
import base64
import hashlib
import json
import time
from Cryptodome.Cipher import AES

# Configuration
SECRET_KEY = "your_secret_key_here"
TOLERANCE_MS = 60000  # 60 seconds tolerance
PROCESSED_NONCES = set()  # In production, use Redis or memory cache with TTL

def decrypt_payload(encrypted_b64: str, key_phrase: str) -> dict:
    # 1. Derive 256-bit AES key with SHA-256
    key = hashlib.sha256(key_phrase.encode('utf-8')).digest()
    
    # 2. Decode Base64
    combined = base64.b64decode(encrypted_b64)
    
    # 3. Extract IV (12 bytes) and ciphertext + tag
    iv = combined[:12]
    ciphertext_with_tag = combined[12:]
    
    # 4. GCM tag is the last 16 bytes
    ciphertext = ciphertext_with_tag[:-16]
    tag = ciphertext_with_tag[-16:]
    
    # 5. Decrypt
    cipher = AES.new(key, AES.MODE_GCM, nonce=iv)
    decrypted_bytes = cipher.decrypt_and_verify(ciphertext, tag)
    
    return json.loads(decrypted_bytes.decode('utf-8'))

def process_knock(encrypted_payload_b64: str, client_ip: str) -> bool:
    try:
        data = decrypt_payload(encrypted_payload_b64, SECRET_KEY)
        
        # Validate timestamp
        now_ms = int(time.time() * 1000)
        payload_time = data["timestamp"]
        if abs(now_ms - payload_time) > TOLERANCE_MS:
            print("Rejected: Timestamp out of range.")
            return False
            
        # Validate nonce
        nonce = data["nonce"]
        if nonce in PROCESSED_NONCES:
            print("Rejected: Duplicate nonce (replay attack).")
            return False
            
        PROCESSED_NONCES.add(nonce) # In production, expire this nonce after 2 mins
        
        # Validate IP
        payload_ip = data["ip"]
        print(f"Valid knock received for IP {payload_ip} (Actual connection IP: {client_ip})")
        
        # TODO: Execute script to open the port for client_ip
        # ...
        
        return True
    except Exception as e:
        print(f"Failed to process knock: {e}")
        return False
```

### Option B: Node.js Server

Using the native `crypto` module:

```javascript
const crypto = require('crypto');

const SECRET_KEY = "your_secret_key_here";
const TOLERANCE_MS = 60000;
const processedNonces = new Set(); // In production, use Redis with TTL

function decryptPayload(encryptedB64, keyPhrase) {
    // 1. Derive 256-bit key using SHA-256
    const key = crypto.createHash('sha256').update(keyPhrase).digest();
    
    // 2. Decode Base64
    const combined = Buffer.from(encryptedB64, 'base64');
    
    // 3. Extract components
    const iv = combined.subarray(0, 12);
    const ciphertext = combined.subarray(12, combined.length - 16);
    const tag = combined.subarray(combined.length - 16);
    
    // 4. Decrypt
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    
    let decrypted = decipher.update(ciphertext, null, 'utf8');
    decrypted += decipher.final('utf8');
    
    return JSON.parse(decrypted);
}

function processKnock(encryptedB64, clientIp) {
    try {
        const data = decryptPayload(encryptedB64, SECRET_KEY);
        
        // Validate timestamp
        const nowMs = Date.now();
        if (Math.abs(nowMs - data.timestamp) > TOLERANCE_MS) {
            console.log("Rejected: Timestamp out of range");
            return false;
        }
        
        // Validate nonce
        if (processedNonces.has(data.nonce)) {
            console.log("Rejected: Duplicate nonce");
            return false;
        }
        processedNonces.add(data.nonce);
        // Expire nonce after TTL
        setTimeout(() => processedNonces.delete(data.nonce), TOLERANCE_MS * 2);
        
        console.log(`Valid knock for IP: ${data.ip} (Connection IP: ${clientIp})`);
        
        // TODO: Open the port for clientIp
        // ...
        
        return true;
    } catch (err) {
        console.error("Decryption or validation failure:", err.message);
        return false;
    }
}
```
