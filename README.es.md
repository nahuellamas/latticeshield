# LatticeShield

<p align="center">
  <a href="README.md">🇺🇸 Read in English</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-1.88%2B-orange?style=for-the-badge&logo=rust&logoColor=white" alt="Rust 1.88+">
  <img src="https://img.shields.io/badge/tests-1070_pasando-brightgreen?style=for-the-badge" alt="1070 tests pasando">
  <img src="https://img.shields.io/badge/handshake_PQC-Rust_puro-blue?style=for-the-badge" alt="Handshake PQC en Rust puro">
  <img src="https://img.shields.io/badge/PQC-ML--KEM--1024_%2B_ML--DSA--87-blueviolet?style=for-the-badge" alt="PQC: ML-KEM-1024 + ML-DSA-87">
  <img src="https://img.shields.io/badge/licencia-Apache--2.0-blue?style=for-the-badge" alt="Apache-2.0">
</p>

> Un reverse proxy cuántico-resistente con su handshake post-cuántico en **Rust puro** — sin FFI en C, sin OpenSSL, sin `oqs-rs` en ese camino.

Agregá cifrado post-cuántico a cualquier servicio TCP **sin tocar una sola línea de tu aplicación**. LatticeShield funciona como sidecar: tus clientes se conectan al bridge, el tráfico viaja cifrado con un canal híbrido **P-384 + ML-KEM-1024 + AES-256-GCM** (suite por defecto en `main`; **X25519 + ML-KEM-768** está disponible como segunda suite), se descifra en el bridge y se reenvía a tu backend por localhost. El bridge también se autentica ante los clientes con firmas **ML-DSA-87** (ML-DSA-65 en la segunda suite) para que puedan verificar criptográficamente que están hablando con el servidor real. La suite por defecto implementa los conjuntos de parámetros de CNSA 2.0.

> **Release publicado**: las dos suites, y el protocolo v2 al que pertenecen, existen solo en `main`. El release publicado, v0.4.0, habla el protocolo anterior con una única combinación: X25519 + ML-KEM-768 con firmas ML-DSA-65. Mirá [Estado frente a CNSA 2.0](#estado-frente-a-cnsa-20).

> **Estado**: LatticeShield es un producto gratuito y de código abierto, en desarrollo activo. No está terminado y todavía no se usó en deployments reales.

**[→ Ponerlo a funcionar en 10 minutos, más el tiempo de compilación](QUICKSTART.md)**

---

## Tabla de contenidos

- [FAQ](#faq)
- [¿Por qué criptografía post-cuántica ahora?](#por-qué-criptografía-post-cuántica-ahora)
- [Cómo funciona](#cómo-funciona)
- [Inicio rápido](#inicio-rápido)
- [Listeners y puertos](#listeners-y-puertos)
- [Referencia de configuración](#referencia-de-configuración)
  - [\[server\]](#server)
  - [\[crypto\]](#crypto)
  - [\[auth\]](#auth)
  - [\[tls\]](#tls)
  - [\[quic\]](#quic)
  - [\[websocket\]](#websocket)
  - [\[admin\]](#admin)
  - [\[control\_plane\]](#control_plane)
  - [\[key\_rotation\]](#key_rotation)
  - [\[logging\]](#logging)
  - [\[metrics\]](#metrics)
  - [Variables de entorno](#variables-de-entorno)
- [Referencia de CLI](#referencia-de-cli)
- [SDK para browsers](#sdk-para-browsers-latticeshieldjs)
- [VK-share](#vk-share)
- [Log de auditoría](#log-de-auditoría)
- [Diseño de seguridad](#diseño-de-seguridad)
- [Estado frente a CNSA 2.0](#estado-frente-a-cnsa-20)
- [Métricas Prometheus](#métricas-prometheus)
- [Estructura del workspace](#estructura-del-workspace)
- [Compilar desde el código fuente](#compilar-desde-el-código-fuente)
- [Tests](#tests)
- [Novedades](#novedades)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

---

## FAQ

**¿Por qué no WireGuard?**

WireGuard usa Curve25519, que el algoritmo de Shor rompe en una computadora cuántica. Además requiere un módulo de kernel o dispositivo TUN — acceso root, restricciones de versión de kernel y reglas de firewall. LatticeShield corre completamente en userspace, no necesita root y se pone delante de cualquier servicio TCP sin tocar el stack de red del OS.

**¿Por qué no TLS 1.3 con extensiones post-cuánticas?**

Podés. Los principales navegadores actuales [ya negocian por defecto un intercambio de clave híbrido post-cuántico](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/browsers-and-post-quantum-cryptography/4579454) cuando el servidor lo admite, como X25519MLKEM768 ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt)). Además, TLS protege cualquier protocolo sobre TCP, no solo HTTPS: un proxy como [nginx](https://nginx.org/en/docs/stream/ngx_stream_ssl_module.html) puede ponerlo delante de un servicio existente. Los certificados públicos de la web siguen usando [firmas RSA o de curvas elípticas](https://raw.githubusercontent.com/cabforum/servercert/main/docs/BR.md), así que ahí la identidad del servidor no resistiría a una computadora cuántica suficientemente grande. El intercambio híbrido solo ya protege el tráfico grabado; las firmas post-cuánticas importan cuando exista esa computadora. Con una CA privada, TLS ya puede usar firmas ML-DSA en algunos stacks: OpenSSL 3.5 las soporta, y [AWS Private CA puede emitir certificados ML-DSA](https://aws.amazon.com/blogs/security/post-quantum-ml-dsa-code-signing-with-aws-private-ca-and-aws-kms/). Si controlás las dos puntas, TLS 1.3 con intercambio de clave híbrido y una CA privada es la alternativa más cercana a LatticeShield; la tabla de abajo la incluye.

**¿Por qué no Cloudflare o un CDN que ya hace PQC?**

Porque tu tráfico pasa por su infraestructura y sus claves. LatticeShield es self-hosted — vos generás las claves, vos corrés el bridge, ningún tercero toca tu texto plano. El modelo de amenaza incluye a tu proveedor de CDN.

**¿Cómo se compara LatticeShield con las alternativas?**

La columna de LatticeShield describe `main`.

| | LatticeShield | WireGuard | Nginx + BoringSSL PQ TLS, certificado público | TLS 1.3, certificado público | TLS 1.3 con intercambio de clave híbrido y una CA privada |
|---|---|---|---|---|---|
| **Intercambio de clave** | P-384 + ML-KEM-1024 o X25519 + ML-KEM-768 (híbrido PQC) | Curve25519 | X25519MLKEM768 cuando el cliente lo admite | Híbrido (X25519MLKEM768) cuando las dos puntas lo admiten; si no, X25519 / ECDH | Híbrido, y [se puede hacer obligatorio](https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts); el [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.txt) también define P-384 + ML-KEM-1024 |
| **Autenticación servidor** | ML-DSA-87 o ML-DSA-65 (firma PQC) | Claves públicas estáticas | ECDSA / RSA | ECDSA / RSA | ML-DSA en algunos stacks; si no, ECDSA / RSA |
| **Transporte** | Cualquier servicio TCP | VPN capa IP | Cualquier servicio TCP | Cualquier servicio TCP | Cualquier servicio TCP |
| **Requiere root** | No | Sí (kernel / TUN) | No | No | No |
| **Seguro PQC hoy** | Sí — KEM + firma | No | Parcial — solo KEM, cuando se negocia el híbrido | Parcial — solo KEM, cuando se negocia el híbrido | Sí con intercambio híbrido y certificados ML-DSA; solo KEM con certificados ECDSA / RSA |
| **Self-hosted** | Sí | Sí | Sí | Sí | Sí |
| **Cambios en backend** | Cero | Cero | Cero | Cero, con un proxy TLS adelante | Cero, con un proxy TLS adelante |
| **Qué necesita cada cliente** | El software cliente (`latticeshield-client`) o el [SDK](#sdk-para-browsers-latticeshieldjs), y la clave pública del bridge (`server.vk`) entregada de antemano. Por defecto, también un par de claves de cliente cuyo `client.vk` esté en el bridge (un browser no puede presentar uno) | WireGuard, la clave pública del peer y su propia clave registrada en el peer | Un cliente TLS; los navegadores actuales funcionan como están | Un cliente TLS; los navegadores actuales funcionan como están | Un cliente TLS que soporte los algoritmos elegidos y confíe en la CA privada |

Al lado de TLS 1.3 con intercambio de clave híbrido y una CA privada, LatticeShield ofrece autenticación post-cuántica del bridge siempre activa en su propio protocolo y sin necesidad de una CA, y la suite de nivel 5 (P-384 + ML-KEM-1024, ML-DSA-87) por defecto en `main`. Igual que un proxy TLS, se pone delante de un servicio TCP existente. Lo que le falta: es un protocolo propio, no un estándar, y no tuvo ninguna revisión independiente, mientras que TLS 1.3 es un estándar con años de uso, varias implementaciones y análisis publicados. Los listeners opcionales TLS y QUIC no usan el handshake de LatticeShield: mirá [qué no es](#qué-no-es).

**¿Está listo para producción?**

Todavía no: mirá la nota de estado al principio de esta página. Las primitivas criptográficas vienen de crates upstream (`libcrux-ml-dsa`, `ml-kem`, `p384`, `x25519-dalek`). El diseño del protocolo y el código de integración son self-reviewed — el proyecto no tiene ninguna validación ni certificación y no tuvo ninguna auditoría de terceros. Si lo probás, correlo detrás de un firewall, monitoreá `/metrics` y mantené `server.sk` fuera de internet. Sobre CNSA 2.0 de la NSA, mirá [Estado frente a CNSA 2.0](#estado-frente-a-cnsa-20).

---

## ¿Por qué criptografía post-cuántica ahora?

En 2024 el NIST finalizó tres estándares de criptografía post-cuántica (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA). El algoritmo de Shor rompe ECDH y RSA en una computadora cuántica suficientemente grande. Los ataques de "cosecha ahora, descifrado después" ya están ocurriendo: adversarios recopilan tráfico cifrado hoy para descifrarlo cuando llegue el hardware cuántico.

LatticeShield usa un **modelo híbrido** (P-384 + ML-KEM-1024 por defecto, o X25519 + ML-KEM-768): cada sesión está protegida por algoritmos clásicos y post-cuánticos al mismo tiempo. Para romper la sesión hay que romper ambos. La criptografía clásica te protege hoy; la post-cuántica protege tu tráfico histórico cuando llegue el hardware cuántico.

---

## Cómo funciona

```
┌───────────────┐    cifrado (PQC)      ┌──────────────────┐    TCP plano    ┌─────────────┐
│    Cliente    │ ─────────────────────▶│  LatticeShield   │────────────────▶│   Backend   │
│  (tu app)     │◀───────────────────── │     Bridge       │◀────────────────│   Servicio  │
└───────────────┘                       └──────────────────┘                 └─────────────┘
              wss:// / TCP / TLS / QUIC                       127.0.0.1:8080
```

| Qué garantiza el bridge | Qué NO cambia |
|---|---|
| El tráfico entre cliente y bridge está cifrado con criptografía cuántico-resistente | Tu **backend** recibe TCP plano — sin cambios en el código |
| El servidor se autentica criptográficamente ante el cliente (ML-DSA-87 o ML-DSA-65) | Tu protocolo HTTP, gRPC o custom pasa sin modificaciones |
| Los clientes también pueden probar su identidad (autenticación mutua) | El bridge es transparente — reenvía bytes, no parsea HTTP |
| Cada sesión usa claves efímeras frescas (forward secrecy perfecta) | Sin módulos de kernel, sin eBPF, sin sidecars que necesiten root |

> **Nota**: los clientes se conectan via el SDK (`@latticeshield/js` para browsers, `latticeshield-client` para server-side) o cualquier cliente TCP que implemente el handshake PQC. Solo el backend no requiere cambios.

---

## Inicio rápido

La idea es simple: tu app sigue corriendo exactamente igual que antes. El bridge se pone adelante, maneja todo el cifrado y reenvía bytes planos a tu app por localhost. Los clientes hablan con el bridge en `:8443`; tu backend sigue en `:8080`. El backend no necesita cambios — los clientes usan el SDK o el proxy `latticeshield-client` para hablar el handshake PQC.

### 1. Instalar

**Esta guía describe `main`. Para seguirla tal como está escrita, compilá desde el código fuente.** Necesitás Git, Rust 1.88 o posterior y un toolchain de C (`aws-lc-rs`, que usan los listeners TLS, compila código C; el [`Dockerfile`](Dockerfile) además instala CMake, Make y Perl para eso):

```sh
git clone https://github.com/nahuellamas/latticeshield.git
cd latticeshield
cargo build --release -p latticeshield-bridge -p latticeshield-cli -p latticeshield-client
export PATH="$PWD/target/release:$PATH"
cd ..
```

La línea `export` vale solo para la shell actual. Compilá el bridge y todos los clientes desde el mismo código.

**El instalador te da otra versión.** Descarga los binarios pre-compilados del último release publicado, v0.4.0, para tu plataforma (Linux x86_64/arm64 o macOS Intel/Apple Silicon):

```sh
curl -fsSL https://raw.githubusercontent.com/nahuellamas/latticeshield/main/install.sh | bash
```

El release v0.4.0 habla el protocolo anterior y no interopera con `main`: un cliente v0.4.0 no puede conectarse a un bridge compilado desde `main`, ni al revés. Sus archivos de clave tienen otro formato y algunos comandos y opciones cambian, así que con esos binarios seguí [la guía de v0.4.0](https://github.com/nahuellamas/latticeshield/blob/v0.4.0/README.es.md#inicio-rápido) en lugar de los pasos de abajo. `--version` no los distingue: por ahora, un build de `main` también imprime 0.4.0. Si usaste el instalador y también compilaste desde el código fuente, fijate qué binario corre tu shell con `command -v latticeshield-bridge`.

#### Verificar un release

Antes de instalar nada, el instalador compara el SHA-256 de cada binario con el `checksums.txt` del release. Para releases desde v0.4.0 (incluidos sus pre-releases), además corre `gh attestation verify` para chequear la attestation de artefacto de GitHub (procedencia de build SLSA): prueba que el binario se compiló desde este repositorio con `.github/workflows/release.yml` para ese tag. Antes de descargar nada, decide si la attestation se puede verificar: no se puede cuando falta `gh`, cuando no soporta `--source-ref` (es muy viejo) o cuando no está autenticado para github.com (falla `gh auth status --hostname github.com`); también cuenta un `gh` que no se puede ejecutar o no se identifica como GitHub CLI (`gh --version` tiene que imprimir `gh version ...`), con su propio aviso. En cualquiera de esos casos el instalador muestra un aviso por stderr que dice cuál es el caso y cómo arreglarlo (instalar `gh`, reinstalar `gh`, actualizar `gh` o correr `gh auth login`) e instala verificando solo los checksums; con `LATTICESHIELD_REQUIRE_ATTESTATION=1` aborta en cambio, antes de descargar cualquier asset del release (la consulta del último release se hace igual antes). Cuando la verificación puede correr y `gh attestation verify` falla, o falla un checksum, no se instala nada. Los releases anteriores a v0.4.0 no tienen attestation: el instalador los rechaza cuando vienen de "latest" y solo los instala si los fijás con `LATTICESHIELD_VERSION`, salteando ese chequeo con un aviso. Las variables booleanas aceptan solo `0` o `1`; cualquier otro valor aborta. El chequeo de downgrade considera un pre-release más viejo que su release final, pero no ordena dos pre-releases de la misma versión (por ejemplo rc.1 frente a rc.2). Para verificar a mano un binario descargado:

```sh
gh attestation verify latticeshield-x86_64-unknown-linux-gnu \
  --repo nahuellamas/latticeshield \
  --signer-workflow nahuellamas/latticeshield/.github/workflows/release.yml \
  --source-ref refs/tags/v0.4.0
```

| Variable | Efecto |
|----------|--------|
| `LATTICESHIELD_VERSION=<tag>` | Instala ese release exacto (por ejemplo `v0.4.0`; si falta la `v` inicial se agrega) en lugar del último; es obligatorio para instalar un release anterior a v0.4.0 |
| `LATTICESHIELD_REQUIRE_ATTESTATION=1` | Aborta antes de descargar cualquier asset del release, en lugar de avisar, cuando la attestation no se puede verificar (falta `gh`, no se puede ejecutar, no soporta `--source-ref` o no está autenticado en github.com), y rechaza releases anteriores a v0.4.0 aunque estén fijados (no tienen attestation) |
| `LATTICESHIELD_ALLOW_DOWNGRADE=1` | Permite reemplazar un binario instalado por una versión más vieja, o por una cuya versión no se puede leer (se rechaza por defecto) |
| `LATTICESHIELD_INSTALL_DIR=<dir>` | Directorio de instalación (por defecto `/usr/local/bin`) |

Una attestation prueba dónde se compiló un binario, no que el código sea confiable: cualquiera con permiso de escritura en el repositorio puede igual publicar un release con attestation.

#### Verificar la firma de un release

**Todavía no hay ningún release firmado, y no se publicó ninguna clave de release.** El CLI de `main` puede chequear una firma ML-DSA-87 que el mantenedor hace offline sobre `checksums.txt`; el CLI del release v0.4.0 no tiene el comando. Cuando un release traiga un `checksums.txt.sig`, verificalo así:

1. Descargá `checksums.txt`, `checksums.txt.sig` y el binario del release, y conseguí la clave pública de release (`release.vk`) y su fingerprint de donde los publique el mantenedor, que no es el release mismo.
2. Chequeá la firma, con el tag que querés instalar:

   ```sh
   latticeshield release verify --vk release.vk --tag <tag> checksums.txt
   ```

3. Compará el fingerprint `SHA-384:` que imprime con el publicado. Si no coinciden, no instales: la firma se hizo con otra clave.
4. Chequeá el binario contra el `checksums.txt` firmado (en macOS, usá `shasum -a 256 -c` en lugar de `sha256sum -c`):

   ```sh
   grep '  latticeshield-x86_64-unknown-linux-gnu$' checksums.txt | sha256sum -c
   ```

Este chequeo necesita un CLI `latticeshield` en el que ya confíes, así que no protege una primera instalación; ese caso lo cubre la attestation de GitHub. `install.sh` no chequea esta firma. Los pasos del mantenedor están en [`RELEASING.md`](RELEASING.md) (en inglés).

### 2. Generar el par de claves

```sh
latticeshield-bridge keygen ./keys
```

Esto crea dos archivos: `server.sk` (clave privada, permisos 0600) y `server.vk` (clave pública). Los dos son archivos de clave v2 (cabecera `LSK2`) con una clave ML-DSA-87; pasá `--algorithm ml-dsa-65` para la suite `x25519-mlkem768`. El bridge usa `server.sk` para firmar su mensaje de bienvenida en cada sesión. Los clientes usan `server.vk` para verificar esa firma — es lo único que impide que un impostor se haga pasar por tu bridge. Tratá `server.sk` como una contraseña: nunca lo comitees, nunca lo copies por HTTP.

> **Si actualizás desde 0.4.0 o anterior**: los archivos de clave de esas versiones se rechazan. Generá pares de claves nuevos (servidor, cliente y admin) y dale a cada cliente el `server.vk` nuevo. Para regenerar claves en un directorio que ya las tiene hace falta `--force`. Una clave ML-DSA-65 nueva funciona solo con `allowed_suites = ["x25519-mlkem768"]` en el bridge y `suites = ["x25519-mlkem768"]` en el cliente.

Las claves de servidor, cliente y admin tienen que usar todas el mismo algoritmo: generalas con el mismo valor de `--algorithm`.

### 3. Escribir la configuración

```sh
cat > config.toml << 'EOF'
[server]
listen_addr      = "0.0.0.0:8443"    # los clientes se conectan acá
backend_addr     = "127.0.0.1:8080"  # tu app ya está escuchando acá

[crypto]
signing_key_path = "./keys/server.sk"

[auth]
require_client_auth = false          # solo para pruebas locales: acepta cualquier cliente
EOF
```

> **Para uso real, exigí autenticación de clientes**: generá un par de claves de cliente (`latticeshield keygen client <dir>`), apuntá `[auth].client_vk_path` a su `client.vk` en el bridge y `[client].client_sk_path` a su `client.sk` en el cliente, y sacá `require_client_auth = false`.

`backend_addr` es donde tu app ya está escuchando. El bridge descifra el tráfico del cliente y reenvía bytes crudos a tu app — sin cambios de código ni dependencias nuevas del lado del backend.

### 4. Arrancar el bridge

```sh
latticeshield-bridge run --config config.toml
```

El bridge ya está aceptando conexiones en `:8443`. Cada cliente recibe un canal cifrado cuántico-resistente fresco. Tu app en `:8080` no ve nada diferente — solo bytes llegando desde localhost.

### 5. Distribuir la clave pública a los clientes

```sh
# Opción A — copiar a un host específico
scp ./keys/server.vk cliente-host:./keys/server.vk

# Opción B — incluir en una imagen Docker
COPY keys/server.vk /etc/latticeshield/server.vk

# Opción C — clientes de browser: usar VK-share (ver más abajo)
```

Cada cliente necesita `server.vk` antes de conectarse. Distribuila fuera de banda — SSH, gestión de configuración, imagen Docker, lo que encaje con tu deployment. Nunca la descargues en tiempo de conexión por el mismo canal que protege; eso anularía la autenticación. Un cliente con la VK incorrecta (o sin VK) rechazará el handshake.

> **La autenticación mutua de clientes** es obligatoria por defecto: sin `[auth].client_vk_path` el bridge no arranca salvo que pongas `require_client_auth = false` (solo para pruebas locales), como en la configuración de arriba. Así acepta cualquier cliente y registra un `WARN` al arrancar: `client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key`. Para uso real, seguí la nota del [paso 3](#3-escribir-la-configuración); las opciones están descriptas en [`[auth]`](#auth).

---

## Listeners y puertos

| Protocolo | Puerto por defecto | Sección | Activar |
|---|---|---|---|
| PQC TCP | `0.0.0.0:8443` | `[server]` | Siempre activo |
| TLS/HTTPS | `0.0.0.0:8440` | `[tls]` | `tls.enabled = true` |
| QUIC (UDP) | `0.0.0.0:8441` | `[quic]` | `quic.enabled = true` |
| WebSocket (WSS) | `0.0.0.0:8446` | `[websocket]` | `websocket.enabled = true` |
| Métricas Prometheus | `0.0.0.0:8444` | `[metrics]` | Siempre activo (HTTP plano) |
| Admin PQC | `127.0.0.1:8445` | `[admin]` | `admin.enabled = true` |

Todos los puertos deben ser distintos. El bridge valida colisiones al iniciar y rechaza arrancar si dos listeners comparten un puerto.

---

## Referencia de configuración

Ejemplo completo con todas las secciones y sus valores por defecto:

```toml
[server]
listen_addr             = "0.0.0.0:8443"
backend_addr            = "127.0.0.1:8080"
max_frame_size          = 65536
handshake_timeout_secs  = 10
max_connections_per_ip  = 50

[crypto]
signing_key_path        = "./keys/server.sk"
allowed_suites          = ["p384-mlkem1024"]   # y/o "x25519-mlkem768"

[auth]
client_vk_path          = "./keys/client.vk"   # obligatorio mientras require_client_auth = true
# require_client_auth   = false                 # por defecto: true

[tls]
enabled                 = false
listen_addr             = "0.0.0.0:8440"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"

[quic]
enabled                 = false
listen_addr             = "0.0.0.0:8441"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"

[websocket]
enabled                 = false
listen_addr             = "0.0.0.0:8446"
cert_path               = "./keys/tls.crt"
key_path                = "./keys/tls.key"
allowed_origins         = ["https://app.example.com"]
handshake_timeout_secs  = 10
max_connections_per_ip  = 100
# require_client_auth   = false                 # por defecto: sigue a [auth].require_client_auth

[admin]
enabled                        = false
listen_addr                    = "127.0.0.1:8445"
control_plane_vk_path          = "./keys/admin.vk"
rate_limit_per_second          = 5
handshake_timeout_secs         = 10

[control_plane]
enabled                  = false
endpoint                 = "https://cp.example.com"
agent_name               = ""           # por defecto usa $HOSTNAME
heartbeat_interval_secs  = 30
install_token            = ""           # o usá la variable $INSTALL_TOKEN
cloud_vk_path            = "./keys/cloud.vk"   # obligatorio cuando enabled = true

[key_rotation]
enabled              = false
max_bytes_per_key    = 10737418240     # 10 GiB
max_seconds_per_key  = 86400           # 24 h

[logging]
level = "info"                          # trace | debug | info | warn | error

[metrics]
listen_addr             = "0.0.0.0:8444"
```

### [server]

| Campo | Por defecto | Validación | Descripción |
|---|---|---|---|
| `listen_addr` | `"0.0.0.0:8443"` | dirección válida | Dirección a la que se vincula el listener PQC TCP |
| `backend_addr` | `"127.0.0.1:8080"` | dirección válida | Backend destino — recibe TCP plano |
| `max_frame_size` | `65536` | 1024–16 777 216 | Tamaño máximo de frame AES-256-GCM en bytes |
| `handshake_timeout_secs` | `10` | ≥ 1 | Segundos permitidos para completar el handshake PQC. Solo aplica al handshake — el relay no tiene timeout |
| `max_connections_per_ip` | `50` | ≥ 1 | Límite de conexiones por IP de origen. Las conexiones en exceso se descartan para prevenir agotamiento de CPU bajo floods de conexiones |

### [crypto]

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `signing_key_path` | `"./keys/server.sk"` | sí | Ruta a la clave de firma (archivo de clave v2, ML-DSA-87 o ML-DSA-65). Generada por `keygen`. El bridge rechaza cargar una clave a la que puedan acceder el grupo u otros (usá permisos `0600`) |
| `allowed_suites` | `["p384-mlkem1024"]` | — | Suites que acepta el bridge: `p384-mlkem1024` (necesita una clave ML-DSA-87) y `x25519-mlkem768` (necesita una clave ML-DSA-65). El bridge no arranca si su clave no puede servir ninguna suite de la lista |

La clave pública (`server.vk`) se carga automáticamente desde al lado de `signing_key_path` (mismo nombre, extensión `.vk`). Se distribuye a los clientes fuera de banda — nunca viaja por el wire. Ver [VK-share](#vk-share) para cómo distribuir la clave pública a clientes de browser automáticamente.

### [auth]

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `client_vk_path` | — | cuando `require_client_auth = true`, acá o en [`[websocket]`](#websocket) | Ruta a la clave pública del cliente (`client.vk`, archivo de clave v2). En los listeners que exigen autenticación del cliente, cada cliente tiene que probar su identidad durante el handshake PQC |
| `require_client_auth` | `true` | — | Si es `true` y falta `client_vk_path`, el bridge no arranca. Ponelo en `false` para aceptar clientes sin autenticación (en ese caso `client_vk_path` se ignora, salvo que el listener WebSocket la exija). El listener WebSocket sigue esta opción salvo que configures `[websocket].require_client_auth` |

Omitir la sección `[auth]` deja `require_client_auth = true`, así que el bridge no arranca hasta que configures `client_vk_path` o desactives la autenticación. Con la autenticación desactivada, el bridge acepta cualquier cliente y no verifica su identidad. Registra un `WARN` al arrancar: `client_auth_enabled=false: mutual authentication is disabled; any client can connect without a verifying key`. Si el listener WebSocket está activado con `[websocket].require_client_auth = true`, ese listener sigue exigiendo la clave de cliente y el `WARN` es en cambio: `auth.require_client_auth=false: native (TCP) clients are accepted without a client key; the WebSocket listener still requires one (websocket.require_client_auth=true)`.

### [tls]

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `enabled` | `false` | — | Activar el listener TLS/HTTPS |
| `listen_addr` | `"0.0.0.0:8440"` | — | Dirección TCP del listener |
| `cert_path` | `"./keys/tls.crt"` | cuando enabled | Certificado PEM |
| `key_path` | `"./keys/tls.key"` | cuando enabled | Clave privada PEM |

Generá un certificado autofirmado para desarrollo: `latticeshield keygen tls ./keys`

### [quic]

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `enabled` | `false` | — | Activar el listener QUIC (UDP) |
| `listen_addr` | `"0.0.0.0:8441"` | — | Dirección UDP del endpoint QUIC |
| `cert_path` | — | cuando enabled | Certificado PEM (puede reutilizarse del TLS) |
| `key_path` | — | cuando enabled | Clave privada PEM |

Cada stream QUIC bidireccional se mapea a una conexión TCP fresca al backend.

### [websocket]

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `enabled` | `false` | — | Activar el listener WSS para el SDK del browser |
| `listen_addr` | `"0.0.0.0:8446"` | — | Dirección TCP |
| `cert_path` | — | cuando enabled | Certificado PEM |
| `key_path` | — | cuando enabled | Clave privada PEM |
| `allowed_origins` | `[]` | — | Array de orígenes permitidos ej. `["https://app.example.com", "http://localhost:3000"]`. Array vacío acepta todos los orígenes y emite un log `WARN` — solo para desarrollo |
| `handshake_timeout_secs` | `10` | — | Timeout del handshake PQC para conexiones WebSocket |
| `max_connections_per_ip` | `100` | — | Límite de conexiones WebSocket por IP |
| `require_client_auth` | sigue a `[auth].require_client_auth` | — | Autenticación del cliente solo en este listener. `true` exige la clave de `[auth].client_vk_path`; sin ella el bridge no arranca. `false` acepta clientes sin clave de cliente y registra un `WARN` al arrancar; los browsers lo necesitan, ver [SDK para browsers](#sdk-para-browsers-latticeshieldjs) |

Los orígenes se normalizan según RFC 6454 (`scheme://host:port`). La comparación es exacta post-normalización — se rechazan paths, query strings y fragmentos.

### [admin]

El canal admin acepta una conexión TCP PQC-autenticada, lee un comando JSON, responde y cierra. El peer que se conecta tiene que autenticarse con la clave de `control_plane_vk_path`; el bridge se autentica con su clave de servidor.

| Campo | Por defecto | Requerido | Descripción |
|---|---|---|---|
| `enabled` | `false` | — | Activar el listener admin |
| `listen_addr` | `"127.0.0.1:8445"` | — | Dirección TCP. Por defecto es loopback — cambialo solo si el control plane corre en un host separado, y configurá el firewall en consecuencia |
| `control_plane_vk_path` | — | cuando enabled | Clave pública del control plane (`admin.vk`); sin ella el bridge no arranca con el listener admin activado |
| `rate_limit_per_second` | `5` | — | Máximo comandos admin por segundo |
| `handshake_timeout_secs` | `10` | — | Timeout del handshake PQC |

Generá un par de claves admin: `latticeshield-bridge admin-keygen ./keys` (ML-DSA-87 por defecto, `--algorithm ml-dsa-65` para `x25519-mlkem768`)  
Colocá `admin.vk` en `control_plane_vk_path` en el bridge; guardá `admin.sk` en el control plane.

### [control_plane]

| Campo | Por defecto | Descripción |
|---|---|---|
| `enabled` | `false` | Enviar heartbeats periódicos al control plane |
| `endpoint` | `""` | URL del control plane ej. `https://cp.example.com` |
| `agent_name` | `""` | Identificador del bridge. Por defecto usa `$HOSTNAME` si está vacío |
| `heartbeat_interval_secs` | `30` | Segundos entre heartbeats (mínimo: 5) |
| `install_token` | `""` | Token de registro. También se puede leer de `$INSTALL_TOKEN` |
| `cloud_vk_path` | — | Clave pública del cloud (archivo de clave v2). Obligatoria cuando `enabled = true`: sin ella el bridge no arranca, y solo ejecuta comandos del cloud cuya firma verifica con esta clave |

Los fallos de heartbeat no son fatales — el bridge sigue sirviendo tráfico si el control plane no está disponible.

### [key_rotation]

| Campo | Por defecto | Validación | Descripción |
|---|---|---|---|
| `enabled` | `false` | — | Activar rotación automática de clave de sesión AES |
| `max_bytes_per_key` | `10737418240` | ≥ 1 MiB | Bytes cifrados antes de rotar (10 GiB por defecto) |
| `max_seconds_per_key` | `86400` | ≥ 60 | Segundos antes de forzar rotación (24 h por defecto) |

Cada sentido (cliente → bridge, bridge → cliente) tiene su propia clave AES-256-GCM, que sale del key schedule del handshake (HKDF-SHA384 para `p384-mlkem1024`, HKDF-SHA256 para `x25519-mlkem768`). La rotación es por sentido: cada lado rota su propia clave de envío mandando un frame KEY_ROTATE con un salt aleatorio de 32 bytes, y los dos lados hacen ratcheting de la clave de ese sentido con el HKDF de la suite (`latticeshield-v2 key rotation c2s` / `s2c`). Las claves anteriores se zeroizan. La rotación también puede dispararse manualmente via el canal admin (comando `Rotate`).

### [logging]

| Campo | Por defecto | Descripción |
|---|---|---|
| `level` | `"info"` | Nivel de log: `trace`, `debug`, `info`, `warn`, `error`. La variable `$RUST_LOG` tiene precedencia |

Las líneas de log de sesiones establecidas, handshakes fallidos y timeouts de handshake terminan con el listener que recibió la conexión: `listener=tcp` (PQC TCP) o `listener=ws` (WebSocket).

### [metrics]

| Campo | Por defecto | Descripción |
|---|---|---|
| `listen_addr` | `"0.0.0.0:8444"` | Dirección del servidor HTTP de métricas Prometheus. Siempre activo — no puede deshabilitarse |

El endpoint responde en `GET /metrics` con formato de texto Prometheus. Retorna headers de seguridad (`X-Content-Type-Options`, `X-Frame-Options`, `Cache-Control: no-store` y una CSP estricta). No expongas este puerto a internet sin un proxy de autenticación adelante.

### Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `RUST_LOG` | — | Reemplaza `[logging].level`. Soporta filtros por módulo ej. `RUST_LOG=latticeshield_bridge=debug` |
| `INSTALL_TOKEN` | — | Reemplaza `[control_plane].install_token` |
| `SHUTDOWN_TIMEOUT_SECS` | `30` | Segundos para drenar sesiones activas en SIGTERM/SIGINT antes de forzar el cierre |
| `LATTICE_VK_TOKEN_MAX` | `1000` | Máximo de entradas en el store in-memory de tokens VK-share |
| `HOSTNAME` | — | Se usa como `agent_name` cuando `[control_plane].agent_name` está vacío |

---

## Referencia de CLI

La generación de claves no sobrescribe: si ya existe alguno de los archivos que escribiría, termina con código 1 y no cambia nada. `--force` reemplaza los archivos; la clave anterior se pierde.

### `latticeshield-bridge` — el daemon proxy

```sh
# Iniciar el bridge
latticeshield-bridge run [--config <ruta>]          # por defecto: ./config.toml

# Generar par de claves del servidor (ML-DSA-87 por defecto)
latticeshield-bridge keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]
# → <dir>/server.sk  (permisos 0600)
# → <dir>/server.vk  (permisos 0644)

# Generar certificado TLS autofirmado (para desarrollo)
# Necesita un bridge compilado con `--features tls-keygen`; `latticeshield keygen tls <dir>` funciona siempre
latticeshield-bridge tls-keygen <dir> [--force]
# → <dir>/tls.crt
# → <dir>/tls.key

# Generar par de claves para el canal admin (ML-DSA-87 por defecto)
latticeshield-bridge admin-keygen <dir> [--algorithm ml-dsa-87|ml-dsa-65] [--force]
# → <dir>/admin.sk  (permisos 0600)
# → <dir>/admin.vk  (permisos 0644)
```

### `latticeshield` — CLI unificado de gestión de claves

```sh
# Generar pares de claves (<dir> por defecto ./keys; --algorithm ml-dsa-87|ml-dsa-65, por defecto ml-dsa-87)
latticeshield keygen server <dir> [--force]   # server.sk (0600) + server.vk (0644)
latticeshield keygen client <dir> [--force]   # client.sk (0600) + client.vk (0644)
latticeshield keygen tls <dir> [--force]      # tls.crt + tls.key (autofirmado, solo dev)
latticeshield keygen release <dir> [--force]  # release.sk (0600) + release.vk (0644), siempre ML-DSA-87; correlo offline
latticeshield keygen audit <dir> [--force]    # audit-slh.sk + audit-mldsa.sk (0600), audit-slh.vk + audit-mldsa.vk (0644); SLH-DSA-SHA2-256s y ML-DSA-87

# Firmar offline un archivo de release para un tag (pasos del mantenedor: RELEASING.md)
latticeshield release sign --sk <release.sk> --tag <tag> <archivo> [--out <sig>] [--force]
# → <archivo>.sig; un archivo existente se reemplaza solo con --force, un archivo de clave o el archivo firmado nunca

# Verificar la firma de un archivo de release
latticeshield release verify --vk <release.vk> --tag <tag> <archivo> [--sig <sig>]
# → Tag del release + fingerprint SHA-384 de la clave; termina con código 0 solo si la firma es válida para ese tag

# Chequear un log de auditoría (el bridge todavía no escribe uno); las tres opciones --expect-* van juntas
latticeshield audit verify --slh-vk <audit-slh.vk> --mldsa-vk <audit-mldsa.vk> <log> \
  [--expect-log-id <hex> --expect-seq <n> --expect-head <hex>]
# → Id del log, líneas, checkpoints, último checkpoint (línea y head), líneas sin firmar; termina con código 0 solo si el log es válido y está firmado

# Inspeccionar una clave pública (server.vk, client.vk, admin.vk, release.vk, audit-mldsa.vk o audit-slh.vk)
latticeshield vk-info ./keys/server.vk
# → Archivo, Algoritmo, Tamaño (clave pública cruda), fingerprint SHA-384

# Solicitar una URL de descarga de VK de un solo uso via el canal admin PQC
latticeshield vk-share \
  --admin-addr 127.0.0.1:8445 \
  --bridge-vk  ./keys/server.vk \
  --admin-sk   ./keys/admin.sk
# → URL de descarga de VK de un solo uso + token + expiración
```

### `latticeshield-client` — proxy cliente PQC server-side

```sh
latticeshield-client --config ./latticeshield-client.toml
```

Acepta conexiones TCP locales y las reenvía al bridge usando el handshake PQC completo — para escenarios server-to-server donde no podés modificar el servicio originador.

`[client].suites` lista las suites que se ofrecen al bridge (por defecto `["p384-mlkem1024"]`; tiene que compartir una suite con `[crypto].allowed_suites` del bridge), y `[client].client_sk_path` apunta a `client.sk` (con `client.vk` al lado) cuando el bridge exige autenticación del cliente. Si el `server.vk` fijado no corresponde a ninguna suite de la lista, el cliente no arranca. La clave de cliente y la clave admin tienen que usar el mismo algoritmo que la clave del servidor; si no coinciden, se rechazan.

**Reconexión automática** (opt-in): cuando el bridge cierra una sesión, el cliente reconecta silenciosamente con backoff exponencial. Cada reconexión realiza un handshake PQC completo y fresco — sin reutilización de sesión ni de claves.

```toml
[reconnect]
max_retries   = 5      # 0 = deshabilitado (por defecto)
base_delay_ms = 100
max_delay_ms  = 30000
```

Suscribite a los eventos de reconexión para re-inicializar el estado del protocolo (re-suscribirse a Redis, reintentar transacciones PostgreSQL, reabrir streams gRPC):

```rust
use latticeshield_client::{run, ReconnectEvent};
use tokio::sync::mpsc;

let (tx, mut rx) = mpsc::channel(16);
tokio::spawn(run(config, Some(tx)));

while let Some(event) = rx.recv().await {
    match event {
        ReconnectEvent::Reconnected { attempt, peer } => { /* re-init state */ }
        ReconnectEvent::Exhausted  { attempts, peer } => { /* give up    */ }
    }
}
```

---

## SDK para browsers (`@latticeshield/js`)

> **Nota de protocolo**: la versión publicada de `@latticeshield/js`, 0.4.0, habla el protocolo anterior y no puede conectarse a un bridge compilado desde `main`, que solo habla el protocolo v2. Un cliente de browser necesita el SDK de `main` y el módulo WebAssembly `latticeshield-wasm`, que no se distribuye: [compilá los dos localmente](#compilar-desde-el-código-fuente) y hacé que tu bundler resuelva el nombre `latticeshield-wasm` a `latticeshield-wasm/pkg/`.

Esta sección describe el SDK de `main`. Conecta una página web con el listener WebSocket del bridge (`:8446`) — sin plugin, sin agente nativo — con el mismo handshake del protocolo v2 que el cliente Rust. La clave del bridge que fijás decide la suite: ML-DSA-87 para `p384-mlkem1024`, ML-DSA-65 para `x25519-mlkem768`. El handshake y el cifrado corren en el módulo WebAssembly dentro de un Web Worker, así que las claves de sesión nunca tocan el hilo principal.

> **Autenticación del cliente**: un browser no presenta ninguna clave de cliente, y el listener WebSocket exige una por defecto. Para aceptar clientes de browser, poné `[websocket].require_client_auth = false` a propósito. Ese listener pasa a aceptar cualquier cliente que complete el handshake, sea un browser o no: el cliente sigue autenticando al bridge con la clave del bridge que tiene fijada, pero el bridge no autentica al cliente. Un `allowed_origins` no vacío deja afuera a las páginas web de otros orígenes, no a los programas, que pueden mandar cualquier header `Origin`.

```ts
import { PQCSession } from '@latticeshield/js';

const session = new PQCSession({
  bridgeUrl:           'wss://bridge.ejemplo.com:8446',
  serverVkFile:        SERVER_VK_FILE,    // Uint8Array con el archivo server.vk — fijado en tiempo de build
  expectedFingerprint: 'SHA-384:<hex>',   // opcional, lo imprime `latticeshield vk-info`
});

session.on('message', (data) => console.log(data));   // suscribite antes de conectar
const { suite, fingerprint } = await session.connect();   // rechaza si falla
await session.send(new TextEncoder().encode('hola'));
```

La página debe ser un contexto seguro (HTTPS o `localhost`), y su Content Security Policy debe permitir el módulo, el worker y la dirección del bridge. Fijá `serverVkFile` en tiempo de build; si tenés que obtenerlo en runtime, fijá `expectedFingerprint` en su lugar. Consultá [`latticeshield-js/README.md`](latticeshield-js/README.md) para la API completa: opciones, eventos, códigos de error, el hook de React `usePQCSession`, `fetchVK`, CSP y SRI.

---

## VK-share

Los clientes de browser necesitan la clave pública del servidor (`server.vk`) antes de poder abrir una sesión. Lo más seguro es embeber la clave en el build, pero LatticeShield también ofrece el mecanismo **VK-share** para distribución dinámica: el bridge genera una URL de un solo uso de corta duración que el cliente puede usar para recuperar la clave via HTTPS.

### Cómo funciona

1. Un operador del control plane envía el comando `GetVkToken` al canal admin (`:8445`). El bridge devuelve un token aleatorio.
2. El cliente descarga `GET https://bridge.ejemplo.com:8440/vk/<token>` — el listener TLS responde con JSON: `server_vk` (el archivo `server.vk` en hexadecimal), `algorithm` y `fingerprint` (SHA-384).
3. El token es de un solo uso y expira a los 10 minutos. Un token desconocido devuelve `404`; uno expirado o ya usado devuelve `410`. El store de tokens está limitado a 1000 entradas; al llegar al límite el canal admin responde las nuevas solicitudes con un error.

### Cuándo usar VK-share

VK-share está diseñado para escenarios donde embeber la clave en el build no es práctico — por ejemplo, un SaaS donde cada tenant tiene su propio bridge y la app de browser necesita descubrir la clave correcta en runtime. Para deployments fijos (tu propia infraestructura, tus propios clientes), distribuir `server.vk` fuera de banda y fijarlo en el build es más simple y tiene una superficie de ataque menor.

### Requisitos

El listener TLS (`[tls]`) debe estar habilitado — VK-share se sirve por HTTPS, no por HTTP plano.

```sh
# Solicitar una URL de descarga de VK de un solo uso via el canal admin PQC
# (requiere canal admin habilitado + par de claves admin generado)
latticeshield vk-share \
  --admin-addr 127.0.0.1:8445 \
  --bridge-vk  ./keys/server.vk \
  --admin-sk   ./keys/admin.sk
# URL de descarga de VK de un solo uso:
#   https://bridge.ejemplo.com:8440/vk/a3f8...
# Token: a3f8...
# Expira en: 10 minutos (600 segundos)

# El cliente descarga la clave pública
curl https://bridge.ejemplo.com:8440/vk/a3f8...
# → {"server_vk":"<hex>","algorithm":"ML-DSA-87","fingerprint":"<hex sha-384>"} (application/json)
```

---

## Log de auditoría

> **Por ahora son solo herramientas: el bridge todavía no escribe un log de auditoría.** Lo que existe en `main` es una biblioteca, [`latticeshield-audit`](latticeshield-audit/OVERVIEW.md) (en inglés), que escribe y verifica logs, y los comandos del CLI que crean sus claves y chequean un log. El CLI del release v0.4.0 no los tiene.

El log de auditoría es un archivo en el que las alteraciones se notan: los eventos se agregan al final, un objeto JSON por línea, y cada línea lleva un valor SHA-384 que depende de todas las líneas anteriores. Un *checkpoint* es una línea que firma todo lo anterior con dos claves, SLH-DSA-SHA2-256s y ML-DSA-87. Las dos firmas tienen que ser válidas.

Creá los dos pares de claves y chequeá un log con los dos archivos `.vk`. Los archivos `.sk` firman el log: mantenelos en secreto.

```sh
latticeshield keygen audit ./audit-keys
latticeshield audit verify --slh-vk ./audit-keys/audit-slh.vk --mldsa-vk ./audit-keys/audit-mldsa.vk audit.jsonl
```

Con un log válido, `audit verify` termina con código 0 e imprime el id del log, la línea y el head del último checkpoint, y cuántas líneas sin firmar lo siguen. Con un log dañado termina con código 1 y nombra la primera línea mala. Un log sin ningún checkpoint se informa como válido pero sin firmar, también con código 1.

**Qué prueba un resultado válido**: ninguna línea anterior al último checkpoint se cambió, sacó, insertó ni reordenó desde que lo firmó quien tiene las dos claves de firma.

**Qué no prueba**:

- **Las líneas posteriores al último checkpoint están encadenadas pero no firmadas.** Quien pueda escribir el archivo puede reescribirlas.
- **Un log reemplazado o cortado puede parecer válido.** Un log reemplazado por una copia más vieja o por otro hecho con las mismas claves, o cortado entre dos checkpoints, pasa el chequeo por sí solo. Se rechaza únicamente si le das el checkpoint que esperás, copiado de un `audit verify` anterior y guardado en otro lado, con `--expect-log-id` (id del log), `--expect-seq` (línea del último checkpoint) y `--expect-head` (head del último checkpoint). Eso cubre las líneas anteriores a ese checkpoint, no las posteriores.

Quien tenga las claves de firma puede escribir líneas falsas de ahí en adelante, y también firmar un pasado distinto; solo el checkpoint esperado muestra esto último.

---

## Diseño de seguridad

### Primitivas criptográficas

| Rol | Algoritmo | Estándar |
|---|---|---|
| Encapsulación de clave | ML-KEM-1024 (suite por defecto) / ML-KEM-768 | NIST FIPS 203 |
| Intercambio de clave clásico | P-384 (suite por defecto) / X25519 | NIST SP 800-56A / RFC 7748 |
| Derivación de clave | HKDF-SHA384 (suite por defecto) / HKDF-SHA256 | RFC 5869 |
| Cifrado simétrico | AES-256-GCM | NIST SP 800-38D |
| Firmas servidor/cliente | ML-DSA-87 (suite por defecto) / ML-DSA-65 | NIST FIPS 204 |
| Contextos de firma | `"latticeshield-v2-server-hello"`, `"latticeshield-v2-client-auth"`, … | FIPS 204 §5.2 |

Suites: `p384-mlkem1024` (0x0002, por defecto; implementa los conjuntos de parámetros de CNSA 2.0) y `x25519-mlkem768` (0x0001). Las primitivas del handshake y de la capa de registros de LatticeShield son Rust puro — sin FFI en C, sin OpenSSL, sin `oqs-rs`. Los listeners TLS, QUIC y WebSocket y el cliente HTTPS del control plane usan `rustls` con `aws-lc-rs`, que es C y assembly. Crates crypto: [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) (=0.0.12, ML-DSA-65 y ML-DSA-87), [`ml-kem`](https://crates.io/crates/ml-kem) (ML-KEM-768 y ML-KEM-1024), [`p384`](https://crates.io/crates/p384), [`x25519-dalek`](https://crates.io/crates/x25519-dalek), [`aes-gcm`](https://crates.io/crates/aes-gcm), [`hkdf`](https://crates.io/crates/hkdf).

> ⚠️ **No se realizó ninguna auditoría de seguridad de terceros.** El proyecto no tiene ninguna validación ni certificación; el diseño del protocolo y el código de integración son self-reviewed únicamente.

### Flujo del handshake (protocolo v2, suite por defecto)

```
Cliente                                    Bridge
  │  M1 ClientHello (1708 B, una suite)       │
  │  = versión + suites ofrecidas + nonce(32) │
  │    + por suite: ECDH pub + ML-KEM EK      │
  │ ─────────────────────────────────────────▶│
  │                                           │  elige una suite de allowed_suites
  │                                           │  ECDH + encapsulación ML-KEM
  │                                           │  key schedule HKDF sobre ambos secretos
  │  M2 ServerHello (6381 B)                  │
  │  = versión + suite + nonce(32) + ECDH pub │
  │    + ML-KEM CT + flag de auth de cliente  │
  │    + firma ML-DSA-87 + MAC                │
  │◀───────────────────────────────────────── │
  │  verifica la firma con server.vk fijada   │
  │  M3 ClientAuth (4696 B, cifrado; solo     │
  │  si el bridge exige auth de cliente)      │
  │ ─────────────────────────────────────────▶│
  │  registro cifrado vacío (confirma claves) │
  │ ─────────────────────────────────────────▶│
  │◀═══ relay cifrado con AES-256-GCM ═══════▶│
  │      (una clave por sentido)              │
```

El cliente habla primero. La firma cubre el transcript, incluidas la versión del protocolo y la suite elegida, así que un downgrade se detecta. Un fallo de handshake se le informa al peer con un motivo. El bridge no reenvía nada hasta que se autentica el registro vacío del cliente.

### Constantes del protocolo de wire

Cada mensaje del handshake es un frame `type u8 | length u32 BE | body` (cabecera de 5 bytes). Tamaños del body en bytes:

| | `x25519-mlkem768` (0x0001) | `p384-mlkem1024` (0x0002, por defecto) |
|---|---|---|
| Clave pública ECDH | 32 | 97 |
| Clave de encapsulación / ciphertext ML-KEM | 1184 / 1088 | 1568 / 1568 |
| Firma | 3309 (ML-DSA-65) | 4627 (ML-DSA-87) |
| Clave pública (cruda; **no** viaja en el wire — pre-compartida) | 1952 | 2592 |
| M1 ClientHello body (una suite ofrecida) | 1254 | 1703 |
| M2 ServerHello body | 4497 | 6376 |
| M3 ClientAuth body | 3373 | 4691 |

Un cliente ofrece como máximo 8 suites. Los archivos de clave tienen una cabecera de 6 bytes (`LSK2`, tipo, algoritmo); un archivo de clave de firma guarda la semilla ML-DSA de 32 bytes. `KEY_ROTATE_FRAME_LEN` mide 61 bytes: tipo(1)+nonce(12)+salt_sellado(32)+tag(16).

### Frame DATA (v3)

```
[0x01][4B len][8B seq u64-BE][12B nonce AES-GCM][ciphertext][16B GCM tag]
```

El nonce es `seq` (8 bytes, big-endian) seguido de la época de clave (4 bytes, big-endian); el receptor lo recalcula y rechaza un frame cuyo nonce no coincide. Cada sentido cifra con su propia clave. El AAD de AES-GCM es el byte de tipo de frame seguido de `seq`, así que el tipo de frame queda autenticado y manipular el número de secuencia se detecta como fallo de autenticación. Los frames repetidos se rechazan inmediatamente (`FrameError::Replay`), y un frame que saltea un número de secuencia falla con `FrameError::SequenceGap`.

### Restricciones de seguridad

| Restricción | Motivo |
|---|---|
| Handshake y capa de registros de LatticeShield en Rust puro, sin FFI en C | Elimina clases enteras de unsafety de memoria en ese camino |
| VK pre-compartida, no en wire | Previene MITM que sustituya la clave pública en el primer connect |
| `wss://` obligatorio en browsers | `ws://` plano expondría el handshake PQC a un atacante de red |
| Semilla de la clave de firma en el heap y zeroizada | Moverla no deja copias de la semilla; se borra al liberarse |
| Contextos de firma por rol (`"latticeshield-v2-…"`) | Separa dominios entre roles y versiones del protocolo |
| Límite de conexiones por IP | Limita el costo de CPU de la firma ML-DSA bajo floods de conexiones |
| Timeout solo en handshake | El relay no tiene timeout — los casos de uso de streaming no son penalizados |

---

## Estado frente a CNSA 2.0

**La suite por defecto implementa los conjuntos de parámetros de CNSA 2.0 para establecimiento de clave, firmas, cifrado simétrico y hashing. LatticeShield no es un producto que cumpla con CNSA 2.0, ni está validado o aprobado, y su establecimiento de clave es un híbrido de diseño propio.** Esta sección describe `main`. El release v0.4.0 es anterior al protocolo v2 y usa ML-KEM-768, ML-DSA-65 y HKDF-SHA256.

CNSA 2.0 es el conjunto de algoritmos resistentes a la computación cuántica que la NSA aprueba para los sistemas de seguridad nacional de EE. UU. (NSS). La primera columna sale del [FAQ de CNSA 2.0 de la NSA, v2.2](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF).

| CNSA 2.0 pide | Qué hace LatticeShield (suite por defecto, `p384-mlkem1024`) | Dónde |
|---|---|---|
| Establecimiento de clave: ML-KEM-1024 | ML-KEM-1024 combinado con ECDH clásico P-384. El híbrido es una construcción propia de LatticeShield, no una identificada por la NSA: ver "No es un protocolo estándar" [más abajo](#qué-no-es) | [`suite.rs`](latticeshield-crypto/src/suite.rs) |
| Firmas: ML-DSA-87 | ML-DSA-87 para autenticar al bridge y al cliente | [`sig.rs`](latticeshield-crypto/src/sig.rs) |
| Cifrado simétrico: AES con claves de 256 bits | AES-256-GCM | [`channel.rs`](latticeshield-crypto/src/channel.rs) |
| Hashing: SHA-384 o SHA-512 | SHA-384 para el transcript, HKDF y HMAC | [`wire.rs`](latticeshield-crypto/src/wire.rs), [`schedule.rs`](latticeshield-crypto/src/schedule.rs) |
| Firma de software y firmware: ML-DSA-87, LMS o XMSS | **Solo la herramienta.** El CLI puede firmar y verificar archivos de release con ML-DSA-87 ([`RELEASING.md`](RELEASING.md)). Los releases publicados todavía no se firman con ella: llevan checksums SHA-256 y una attestation de GitHub | [`relsig.rs`](latticeshield-crypto/src/relsig.rs), [`release.yml`](.github/workflows/release.yml) |

El bridge acepta y el cliente ofrece solo esta suite, salvo que cambies `allowed_suites` o `suites`.

El [FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) da las fechas para los NSS: CNSA 2.0 exigido en adquisiciones nuevas desde el 1 de enero de 2027, equipamiento que no lo soporte retirado a más tardar el 31 de diciembre de 2030, y CNSA 2.0 obligatorio a más tardar el 31 de diciembre de 2031, con excepciones.

### Qué no es

- **No está validado.** El proyecto no tiene ninguna validación CAVP, CMVP ni NIAP y no tuvo ninguna auditoría de terceros. La NSA dice que los algoritmos resistentes a la computación cuántica en sistemas de misión NSS [deberían implementarse como productos validados por NIAP](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF) o según otra guía específica de implementación.
- **No es un protocolo estándar.** El handshake es un diseño propio de LatticeShield. La NSA dice que [no se usen soluciones resistentes a la computación cuántica no estandarizadas en sistemas de misión NSS](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), salvo las que recomienda específicamente. No exige híbridos y, cuando se usa uno, solo considera conforme a CNSA 2.0 la construcción híbrida que ella misma identificó. La combinación P-384 + ML-KEM-1024 de LatticeShield es una construcción propia, no una de esas, y P-384 por sí solo no es resistente a la computación cuántica.
- **No son todas las suites.** La suite opcional `x25519-mlkem768` (X25519, ML-KEM-768, ML-DSA-65, SHA-256) no usa los conjuntos de parámetros de CNSA 2.0.
- **No son los listeners TLS y QUIC.** Los dos vienen deshabilitados por defecto. Terminan TLS 1.3 y reenvían al backend sin el handshake de LatticeShield: no hay ML-KEM-1024, y al servidor lo autentica tu certificado TLS, no la clave ML-DSA del bridge. Con la configuración por defecto de `rustls` que usan, el intercambio de clave es X25519 + ML-KEM-768 o puramente clásico, y el cifrado puede ser AES-128-GCM o ChaCha20-Poly1305, según el cliente.
- **No es VK-share.** Se sirve en el listener TLS. Una clave pública obtenida por VK-share es tan auténtica como esa conexión TLS, no más. El chequeo independiente es el fingerprint que imprime `latticeshield vk-info`, recibido por otro canal (`expectedFingerprint` en el [`fetchVK`](latticeshield-js/README.md) del SDK en `main`; la 0.4.0 publicada no lo tiene).
- **No es la conexión al backend.** El bridge reenvía TCP plano a tu backend.
- **No es la conexión al control plane.** Viene deshabilitada por defecto; los comandos y los heartbeats van firmados con ML-DSA (el registro inicial no), pero el transporte HTTP(S) no es el handshake de LatticeShield.
- **No hay protección de claves por hardware ni RNG validado.** La clave de firma es una semilla de 32 bytes en un archivo sin cifrar (modo 0600), y la aleatoriedad viene del sistema operativo.
- **No es el SDK para browsers publicado.** `@latticeshield/js` 0.4.0 habla el protocolo anterior (ML-KEM-768, ML-DSA-65). El SDK de `main` habla el protocolo v2 con la misma implementación que el bridge, `latticeshield-crypto`, compilada a WebAssembly. Ese módulo no se distribuye, ni en el paquete npm ni en otro lado: lo compilás vos.
- **No hay log de auditoría firmado en el bridge.** Sus eventos van solo al log del proceso y a contadores de métricas. El [log de auditoría](#log-de-auditoría) es por ahora una biblioteca y herramientas del CLI.
- **No es SLH-DSA.** Se usa solo para el [log de auditoría](#log-de-auditoría) y [no es parte de CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), y el crate que lo implementa, `slh-dsa` 0.2.0, nunca tuvo una auditoría independiente ("has never been independently audited"), según sus autores.
- **Crates criptográficos anteriores a 1.0.** `ml-kem` 0.3.5, `libcrux-ml-dsa` 0.0.12, `p384` 0.14.0, `aes-gcm` 0.10.3, `hkdf` 0.12.4, `hmac` 0.12.1, `sha2` 0.10.9 y, solo para el log de auditoría, `slh-dsa` 0.2.0. [`deny.toml`](deny.toml) documenta dos excepciones de avisos de seguridad, ambas por crates sin mantenimiento: `rustls-pemfile` (carga los certificados TLS) y `proc-macro-error2` (solo en tiempo de compilación).

### Los resultados sobre retículos de fines de 2026

El 30 de noviembre de 2026, el Cryptography Incident Review Group (CIRG) publicó una [evaluación de resultados nuevos de Anthropic](https://cirg.org/statements/1/): un ataque cuántico a algunos problemas de retículos modulares, la familia en la que se basan ML-KEM y ML-DSA. Según el CIRG, por ahora el ataque, aplicado a esos estándares, necesita muchísimo más cómputo que los mejores ataques anteriores, que ya están muy lejos de ser prácticos; el CIRG también espera que el ataque mejore. El NIST dijo que [sigue confiando en sus estándares post-cuánticos](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security). El [aviso de la NSA de diciembre de 2026](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) lista ML-KEM-1024 y ML-DSA-87 para CNSA 2.0.

| Consejo del CIRG | LatticeShield hoy |
|---|---|
| Recomienda el nivel de seguridad más alto que soporte cada aplicación | ML-KEM-1024 y ML-DSA-87 por defecto |
| Recomienda sistemas ágiles, para poder reemplazar un esquema rápido | Dos suites, negociadas en el handshake; la firma cubre la elección |
| Alienta los híbridos que combinen fundamentos matemáticos distintos | Parcial: el intercambio de clave suma P-384, que [no es resistente a la computación cuántica](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF); las firmas dependen solo de ML-DSA, salvo en las herramientas del log de auditoría, que suman SLH-DSA |

---

## Métricas Prometheus

Expuestas en `http://<metrics_addr>/metrics` (HTTP plano, sin autenticación).

| Métrica | Tipo | Descripción |
|---|---|---|
| `latticeshield_connections_total` | Counter | Total de conexiones aceptadas |
| `latticeshield_connections_active` | Gauge | Sesiones actualmente abiertas |
| `latticeshield_handshake_duration_seconds` | Histogram | Latencia del handshake PQC |
| `latticeshield_bytes_transmitted_total` | Counter | Total de bytes cifrados transmitidos |
| `latticeshield_channel_errors_total` | Counter | Errores AES-GCM / framing, incluidos los fallos de handshake |
| `latticeshield_key_rotations_total` | Counter | Eventos de rotación de clave de sesión |

El endpoint `/metrics` retorna `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store` y una `Content-Security-Policy` estricta.

---

## Estructura del workspace

```
latticeshield/
├── latticeshield-crypto/             # Protocolo v2: ML-KEM, P-384/X25519, ML-DSA, AES-256-GCM, HKDF
├── latticeshield-bridge/             # Binario del proxy inverso + todos los listeners + config
├── latticeshield-client/             # Proxy cliente PQC server-side (server-to-server)
├── latticeshield-cli/                # CLI unificado de gestión de claves (binario `latticeshield`)
├── latticeshield-audit/              # Biblioteca del log de auditoría: escritura y verificación (el bridge todavía no la usa)
├── latticeshield-wasm/               # latticeshield-crypto compilado a WASM (para browsers)
├── latticeshield-js/                 # Paquete npm @latticeshield/js (PQCSession, usePQCSession)
└── latticeshield-integration-tests/  # Tests de clasificación de reconexión por protocolo (solo dev)
```

---

## Compilar desde el código fuente

```sh
# Requiere Rust 1.88+
cargo build --release -p latticeshield-bridge   # daemon proxy inverso
cargo build --release -p latticeshield-cli      # CLI de gestión de claves
cargo build --release -p latticeshield-client   # proxy cliente PQC server-side

# Compilar el módulo WASM del browser (requiere wasm-pack)
# --no-opt: sin esa opción la compilación falla con wasm-pack 0.14.0 y rustc 1.94.0, porque el wasm-opt que descarga rechaza la salida del compilador
wasm-pack build --target bundler --no-opt latticeshield-wasm

# Compilar el SDK de JavaScript
cd latticeshield-js && npm install && npm run build
```

---

## Tests

```sh
cargo test --workspace                    # 806 tests en Rust (más 7 ignorados: 4 solo con Docker y 3 barridos extendidos)
cd latticeshield-js && npm test           # 264 tests unitarios en TypeScript
npm run test:interop                      # 23 casos de interoperabilidad, también desde latticeshield-js/
```

El badge cuenta los tests en Rust y los tests unitarios en TypeScript, no los casos de interoperabilidad. Esos corren el SDK en Node, no en un browser, contra un bridge real, y necesitan los binarios y el módulo WebAssembly [compilados antes](latticeshield-js/README.md#interop-tests).

| Crate / Paquete | Tests | Cobertura destacada |
|---|---|---|
| `latticeshield-bridge` | 428 (139 unit lib + 250 unit main + 39 integración) | Validación de config, integración TCP/WebSocket/TLS/healthz, límite por IP, canal admin |
| `latticeshield-client` | 81 (54 unit + 27 integración) | Ciclo de vida del proxy cliente, handshake PQC, config, reconexión automática |
| `latticeshield-crypto` | 220 (33 unit + 187 integración) | Vectores de handshake, anti-replay, rotación de clave, separación de dominio de firma |
| `latticeshield-cli` | 31 (1 unit + 30 integración) | Integración CLI de gestión de claves |
| `latticeshield-wasm` | 24 (1 unit + 23 integración) | Sesión cliente del protocolo v2 |
| `latticeshield-integration-tests` | 22 (2 gRPC + 2 HTTP + 1 matrix + 6 TCP raw + 11 stack v2) | Clasificación de reconexión por protocolo, invariante de claves efímeras PQC |
| `latticeshield-js` | 264 unit | Ciclo de vida y opciones de PQCSession, orden de envío, cierre inesperado, hook de React, `fetchVK` |
| `latticeshield-js` (interop) | 23 | Bridge real, ambas suites: eco, rotación de clave, rechazos, bridge terminado, `fetchVK` |

---

## Benchmarks

Microbenchmarks en memoria (sin I/O de red — todos los bytes pasan por `Vec<u8>` / `Cursor`):

```sh
cargo bench -p latticeshield-crypto
```

Los benchmarks miden el handshake del protocolo v2 por suite y el sellado y la apertura de registros. Acá no se publican tiempos.

---

## Novedades

### v0.4.0 — Release de seguridad: fix de reuso de nonce en el canal + releases atestados (2026-12-08)

Corrige el reuso de nonce de AES-256-GCM en el canal cifrado (todas las versiones hasta 0.3.7 inclusive): las dos direcciones compartían una clave y una secuencia de nonces. Ahora cada dirección tiene su propia clave derivada con HKDF, y el tipo de frame está autenticado. Corrige unos 30 avisos de seguridad de dependencias (entre ellos `x25519-dalek` 3, `libcrux-ml-dsa` 0.0.12 y `ml-kem` 0.3.5), rechaza claves de encapsulamiento ML-KEM que no pasan el chequeo de FIPS 203, y publica los binarios con atestaciones de artefactos de GitHub que `install.sh` verifica con `gh`. **Breaking:** el canal cifrado no es compatible a nivel wire con 0.3.7; actualizá juntos el bridge, el cliente, la CLI y el SDK de JS.

### v0.3.7 — Metadatos de provenance para npm (2026-05-23)

La publicación v0.3.6 a npm falló con un error de atestación de sigstore porque `--provenance` requiere que el campo `repository.url` del `package.json` coincida con la URL del repositorio en GitHub. Se agregaron los campos `repository`, `homepage`, `bugs`, `keywords` y `author` al `package.json` de `@latticeshield/js`. Esta es la primera versión de `@latticeshield/js` publicada exitosamente en npm con provenance attestation completo.

### v0.3.6 — Hardening de .gitignore + toolchain para Trusted Publishing de npm (2026-05-22)

Se endureció el `.gitignore` para prevenir commits accidentales de secretos. Anteriormente solo se ignoraba `/etc/latticeshield/keys/`, por lo que un developer que ejecutara `latticeshield-bridge keygen ./keys` desde la raíz del repo podía commitear su clave privada ML-DSA-65 con un `git add .` descuidado. El `.gitignore` actualizado ahora cubre `keys/`, `*.sk`, `.env.*`, `latticeshield-js/dist/`, `*.log`, `.idea/` y `.vscode/`.

El job `publish-npm` de CI fue actualizado de Node 20 a Node 22 e instala npm 11.5.1+ — el mínimo requerido por el camino Trusted Publishing (OIDC) de npm. El workflow también agrega un path de bootstrap con `NODE_AUTH_TOKEN` que migra graciosamente a Trusted Publishing después del primer publish exitoso, luego del cual se pueden remover todas las credenciales permanentes.

### v0.3.5 — Hotfix del toolchain de build para @latticeshield/js (2026-05-22)

El workflow de release de v0.3.4 falló en el step `publish-npm` porque vite 8.x rolldown requiere una entrada `build.lib` explícita para builds de librería — que nunca se creó. El fix cambia `@latticeshield/js` de `vite build` a `tsc` directamente, que ya tenía `declaration: true` y `outDir: ./dist` en `tsconfig.json` y emite tanto `.js` como `.d.ts` sin dependencias de desarrollo adicionales. El postbuild `scripts/sri.mjs` también fue actualizado para omitirse graciosamente cuando el archivo wasm no está presente en los jobs de publish de CI.

### v0.3.4 — Hardening de producto, seguridad y auditoría adversarial (2026-05-22)

**Cambio breaking:** el listener TLS (`[tls].enabled = true`) ahora exige TLS 1.3 únicamente. Los clientes TLS 1.2 serán rechazados en el handshake. El listener PQC en el puerto 8443 y el listener WebSocket en el 8446 ya eran TLS 1.3-only por defecto en rustls; este release alinea el listener HTTPS estándar en el puerto 8440.

Las respuestas de heartbeat del cloud ahora se verifican con ML-DSA-65 antes de despachar `BridgeCommand::Rotate`. Configurá `[control_plane].cloud_vk_path` con la clave verificadora del cloud para habilitarlo — es backward compatible; sin el config el bridge se comporta igual que antes. Una ventana de timestamp de 300 segundos rechaza respuestas firmadas que se intenten reproducir (replay). El listener QUIC incorpora el límite de conexiones por IP consistente con TCP y WebSocket. `RegistrationPayload` ya no incluye `backend_addr`, evitando que la topología interna se filtre al control plane del cloud. Al iniciar, se emite un `warn!` si `install_token` está en el TOML en lugar de la variable de entorno `$INSTALL_TOKEN`.

Varios fixes defensivos completan el release: el body de respuesta del heartbeat está limitado a 1 MiB para prevenir OOM desde un endpoint cloud hostil, el overflow del campo `ts` está protegido con `checked_sub` + `saturating_abs`, y todas las ramas de respuesta cloud malformada ahora fallan cerradas con `warn!`. La imagen builder de Docker pasa de `rust:1.87-slim` a `rust:1.87-alpine` (~0–14 CVEs high vs ~23 en la variante Debian). El job `publish-npm` ahora depende de que la compilación cruzada de binarios termine exitosamente, evitando un release de npm sin los binarios del bridge correspondientes.

### v0.3.3 — Parches de seguridad de dependencias + Builds reproducibles (2026-05-22)

`Cargo.lock` ahora se trackea en el control de versiones, habilitando que Dependabot resuelva versiones exactas y permitiendo builds bit-a-bit reproducibles entre máquinas. El lockfile estaba previamente gitignored como default de `cargo new --lib` — un residuo de cuando el workspace era solo lib y nunca se revisó después de que el bridge y el client se sumaran como binarios.

Cierra 5 alertas de Dependabot vía bumps transitivos de patch: `libcrux-ml-dsa` 0.0.8 → 0.0.9 (fix del `use_hint` en AVX2 — GHSA-fhvh-vw7h-9xf3), `rustls-webpki` 0.103.10 → 0.103.13 (panic en parsing de CRL + fixes de name constraints), y `rand` 0.8.5/0.9.2 → 0.8.6/0.9.4 (fix de soundness en `rng()`). El deployment de producción no era explotable en ningún caso (backend portable de ML-DSA, sin validación de CRL, sin URI name constraints, sin logger custom de `rand`), pero el upgrade reduce la superficie de riesgo y limpia cuatro ignores del `deny.toml`.

También limpia un backlog de 17 fixes de clippy 1.94 que tenía CI rojo en `main` desde el refresh del toolchain. Sin cambio de comportamiento.

### v0.3.2 — Reconexión PQC automática server-side (2026-05-15)

`latticeshield-client` ahora soporta reconexión automática transparente con backoff exponencial. Cuando el bridge cierra una sesión, el cliente re-establece la conexión silenciosamente realizando un handshake PQC completo y fresco en cada intento (ML-KEM-768 + X25519 + ML-DSA-65). Sin reutilización de sesión ni de claves, nunca.

Opt-in via la sección `[reconnect]` del TOML (`max_retries = 0` por defecto, preservando el comportamiento actual). Un canal `ReconnectEvent` le avisa a la app cuando ocurre una reconexión para que pueda re-inicializar el estado del protocolo (re-suscribirse a Redis, reintentar transacciones PostgreSQL, reabrir streams gRPC). Los fallos de autenticación (firma VK incorrecta) nunca se reintentan — se propagan de inmediato.

El nuevo crate `latticeshield-integration-tests` clasifica el comportamiento de reconexión por protocolo e incluye un test `reconnect_pqc_invariant` que verifica claves efímeras frescas en cada reconexión comparando dos payloads consecutivos del wire `ClientResponse`.

### v0.3.1 — Reconexión automática del SDK del browser + fixes de CLI (2026-05-14)

Se corrigieron dos bugs que hacían que la reconexión automática en `@latticeshield/js` estuviera permanentemente rota. La clave pública del servidor se zeroeaba silenciosamente después del primer handshake (detachment de buffer Transferable), y los cierres inesperados de WebSocket no se detectaban (no se emitía el evento `close`). El hook `usePQCSession` ya tenía lógica completa de reconexión — ahora se dispara correctamente. También se corrige un mismatch de layout en `seqToNonce` (bytes 4–11 en lugar de 0–7) que causaba fallos de descifrado desde el segundo frame en adelante.

`latticeshield vk-share` fue reescrito para usar el canal admin PQC real (`--admin-addr`, `--bridge-vk`, `--admin-sk`) en lugar de un endpoint HTTP Bearer que no existía. El bind por defecto del canal admin cambió de `0.0.0.0:8445` a `127.0.0.1:8445` — solo loopback por defecto, se necesita config explícita para acceso remoto.

### v0.3.0 — Hardening de seguridad (2026-05-13)

Cierra 9 hallazgos pendientes de auditoría de seguridad. Introduce separación de dominio ML-DSA-65 (contexto de firma `latticeshield-v1`), normalización de origen WebSocket (RFC 6454), protección contra DoS en el store de tokens VK (cap 1000, evicción, HTTP 429), headers de seguridad en `/metrics`, límite de conexiones TCP por IP, timeout dedicado para el handshake PQC, y corrección de una función de descarga de clave rota en el SDK JavaScript. Bump de versión 0.2.0 → 0.3.0 (breaking: cambio de contexto de firma).

---

## Contribuir

Los pull requests son bienvenidos. Antes de abrir uno:

1. `cargo test --workspace` — todos los tests de Rust deben pasar
2. `cd latticeshield-js && npm test` — todos los tests de TypeScript deben pasar
3. `cargo fmt --check` — el código debe estar formateado
4. `cargo clippy -- -D warnings` — sin nuevas advertencias

Para cambios más grandes que un bugfix, abrí un issue primero para discutir el enfoque antes de escribir código. El proyecto sigue [Conventional Commits](https://www.conventionalcommits.org/). No incluyas atribuciones de IA en los mensajes de commit.

---

## Licencia

Apache 2.0 — ver [LICENSE](LICENSE).
