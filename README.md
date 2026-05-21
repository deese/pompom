# Pompom — Port Knocking Service

Servicio HTTP que recibe "knocks" cifrados desde la app Android, valida su autenticidad y abre temporalmente un puerto del firewall del host mediante `ipset` + `iptables`.

---

## Requisitos del host

- Docker con soporte para `network_mode: host`
- Módulo del kernel `xt_set` cargado (normalmente incluido en cualquier distro moderna):
  ```bash
  modprobe xt_set
  ```
- `ipset` instalado en el host (opcional, el contenedor lo trae, pero el host necesita el módulo del kernel):
  ```bash
  # Debian/Ubuntu
  apt install ipset
  # RHEL/Rocky
  dnf install ipset
  ```

---

## Instalación rápida

```bash
# 1. Clona el repositorio
git clone <repo-url>
cd pompom-backend

# 2. Configura las variables de entorno
cp .env.example .env
nano .env          # edita al menos SECRET_PASSPHRASE y TARGET_PORT

# 3. Construye y arranca
docker compose up -d

# 4. Verifica que está corriendo
docker compose logs -f
```

Al arrancar verás algo como:
```
[INIT] ipset "pompom_allowed" ready, iptables rule active for port 22 (TTL 600 s)
pompom listening on :8080/knock (target port: 22, expiry: 10min)
```

---

## Variables de entorno

| Variable | Descripción | Default |
|---|---|---|
| `SECRET_PASSPHRASE` | Frase secreta compartida con la app Android. Se deriva con SHA-256 para obtener la clave AES-256. **Obligatoria.** | — |
| `LISTEN_ADDR` | Dirección y puerto donde escucha el servidor HTTP | `:8080` |
| `KNOCK_PATH` | Path del endpoint. Recomendable usar algo oscuro como `/xk3p9q` | `/knock` |
| `TARGET_PORT` | Puerto que se abrirá en el firewall al recibir un knock válido | `22` |
| `IPSET_NAME` | Nombre del ipset que se creará/usará en el host | `pompom_allowed` |
| `TOLERANCE_MS` | Ventana de tiempo máxima (ms) para aceptar un knock. Protege contra replays tardíos | `60000` (60 s) |
| `RULE_EXPIRY_MINUTES` | Minutos tras los que la IP se elimina automáticamente del ipset | `10` |
| `TLS_CERT` | Ruta al certificado TLS (ej. Let's Encrypt). Si se define junto a `TLS_KEY`, se usa este certificado. | — |
| `TLS_KEY` | Ruta a la clave privada TLS. | — |
| `TLS_AUTO` | Si es `true` y no hay `TLS_CERT`/`TLS_KEY`, genera un certificado self-signed en memoria al arrancar. | `true` |

---

## TLS / HTTPS

Por defecto, pompom arranca con **HTTPS** utilizando un certificado **self-signed** generado en memoria automáticamente. No se crean archivos temporales en disco.

### Opciones disponibles

1. **Certificado propio (recomendado para producción)**
   Define `TLS_CERT` y `TLS_KEY` apuntando a tus archivos PEM:
   ```bash
   TLS_CERT=/etc/letsencrypt/live/tu.dominio.com/fullchain.pem
   TLS_KEY=/etc/letsencrypt/live/tu.dominio.com/privkey.pem
   TLS_AUTO=true   # se ignora porque hay certificado configurado
   ```

2. **Self-signed automático (por defecto)**
   Si no configuras `TLS_CERT`/`TLS_KEY` y dejas `TLS_AUTO=true`, el servidor generará un certificado RSA-2048 auto-firmado válido por 365 días.

3. **HTTP plano**
   Si necesitas HTTP sin cifrado (por ejemplo, detrás de un reverse proxy que termina TLS), desactívalo:
   ```bash
   TLS_AUTO=false
   ```

---

## Cómo funciona

```
App Android
    │  POST /knock  { "payload": "<base64>" }
    ▼
Pompom (contenedor, network_mode: host)
    ├─ Descodifica Base64
    ├─ Descifra AES-256-GCM (IV 12 bytes + ciphertext + tag 16 bytes)
    ├─ Valida timestamp (± TOLERANCE_MS)
    ├─ Valida nonce (anti-replay, TTL 2× tolerancia)
    ├─ Valida que clientIP sea una IP bien formada
    └─ ipset add -exist pompom_allowed <IP> timeout <segundos>
           │
           └─► Kernel del host: IP autorizada durante RULE_EXPIRY_MINUTES
```

La regla iptables se instala una sola vez al arrancar:
```
iptables -I INPUT -p tcp --dport <TARGET_PORT> -m set --match-set pompom_allowed src -j ACCEPT
```

A partir de ahí solo se manipula el ipset, no las reglas de iptables.

---

## Verificar el estado en el host

```bash
# Ver IPs autorizadas actualmente (con TTL restante)
ipset list pompom_allowed

# Ver la regla de iptables instalada
iptables -L INPUT -n -v | grep pompom

# Ver logs en tiempo real
docker compose logs -f
```

---

## Seguridad

- **No se expone información en las respuestas de error.** Todos los rechazos devuelven `401` sin cuerpo.
- **Anti-replay dual:** timestamp (ventana ± 60 s) + nonce único con TTL.
- **La IP usada es siempre la de la conexión TCP** (`r.RemoteAddr`), nunca cabeceras como `X-Forwarded-For`. Esto evita que un atacante abra puertos para IPs ajenas manipulando cabeceras HTTP.
- **Validación de IP:** la IP se valida con `net.ParseIP` antes de pasarla a cualquier comando del sistema. `exec.Command` no usa shell (no hay riesgo de `;` injection), pero se valida igualmente.
- **Sin dependencias externas:** toda la criptografía usa la librería estándar de Go.
- Considera poner el servicio detrás de un firewall que solo permita conexiones al puerto `LISTEN_ADDR` desde rangos de IPs de confianza (ej. la IP del operador móvil).

---

## Troubleshooting

**`ipset create` falla al arrancar**
El módulo `ip_set` no está cargado: `modprobe ip_set && modprobe xt_set`

**`iptables` falla con "Can't initialize iptables table"**
El contenedor necesita `--cap-add NET_ADMIN`. Verifica que `docker-compose.yml` incluye `cap_add: [NET_ADMIN, NET_RAW]` y que usas `network_mode: host`.

**Las IPs no expiran**
Comprueba que el set fue creado con soporte de timeout: `ipset list pompom_allowed` debe mostrar `Header: family inet hashsize ... timeout <N>`.

**El knock llega pero `[REJECT] timestamp out of window`**
El reloj de la app y el del servidor están desfasados. Verifica NTP en el servidor: `timedatectl status`.
