<div align="center">

<img src=".github/banner.svg" alt="Frida-Forge" width="100%">

<p>
  <img src="https://img.shields.io/badge/platform-Android-3ddc84?style=flat-square&logo=android&logoColor=white" alt="Android">
  <img src="https://img.shields.io/badge/no_root-✓-f59e0b?style=flat-square" alt="no root">
  <img src="https://img.shields.io/badge/no_CA-✓-f59e0b?style=flat-square" alt="no CA">
  <img src="https://img.shields.io/badge/frida-17.16.4-ef4444?style=flat-square" alt="frida">
  <img src="https://img.shields.io/badge/license-MIT-blue?style=flat-square" alt="MIT">
</p>

**Intercepta o tráfego HTTPS de um app Android já instalado — sem root e sem instalar CA no aparelho.**

</div>

Ela repackageia o APK do app com um **frida-gadget** embutido + um script que:

1. **Redireciona todo o tráfego** do app para o seu proxy (Caido).
2. **Desabilita a validação/pinning de TLS** — assim o certificado do proxy é
   aceito de forma transparente, sem precisar instalar CA nenhuma.

Depois realinha, re-assina e reinstala todos os APKs (inclusive splits) e faz a
ponte do proxy por USB com `adb reverse`.

> ⚠️ **Uso autorizado apenas.** Use somente em apps e dispositivos que você tem
> permissão explícita para testar. Interceptar tráfego de terceiros sem
> autorização é ilegal (no Brasil, Lei 12.737/2012 e LGPD).

## Como funciona

<div align="center">
  <img src=".github/how-it-works.svg" alt="Pipeline do Frida-Forge: build no Mac + runtime dentro do app" width="100%">
</div>

## Vantagens

<div align="center">
  <img src=".github/advantages.svg" alt="Frida-Forge vs. o jeito tradicional" width="100%">
</div>

## Requisitos

Funciona em **macOS e Linux**. Dependências:

- `adb` (android-platform-tools)
- `apktool`
- Java (OpenJDK) — já vem com o `apktool`
- `node` / `npm` (para o `frida-compile`)
- `uber-apk-signer.jar` (já incluso em `frida_forge/vendor/`)
- `frida-compile` + `frida-java-bridge` — `cd frida_forge/scripts && npm install`
- frida-gadget (baixado sob demanda para a ABI do aparelho, cacheado em
  `frida_forge/vendor/gadget/`)

**macOS** (Homebrew):

```bash
brew install --cask android-platform-tools
brew install apktool node          # apktool já traz o OpenJDK
```

**Linux** (Debian/Ubuntu):

```bash
sudo apt install android-tools-adb apktool default-jdk nodejs npm
# Arch: sudo pacman -S android-tools apktool jdk-openjdk nodejs npm
```

Depois, em qualquer um dos dois:

```bash
cd frida_forge/scripts && npm install   # frida-compile + frida-java-bridge
```

Rode `./frida-forge doctor` para checar tudo de uma vez (as dicas de instalação
se ajustam ao seu sistema).

## Uso

```bash
# 1. Confira ambiente + device
./frida-forge doctor

# 2. Liste os apps instalados
./frida-forge list --filter banco

# 3. Faça o patch + instale + intercepte
./frida-forge run com.exemplo.app
#   proxy padrao: 127.0.0.1:8080 (via adb reverse -> Caido em 0.0.0.0:8080)
```

Opções úteis do `run`:

| Flag | Efeito |
|------|--------|
| `--wifi` | **modo sem cabo**: usa o IP do Mac na rede como proxy (grava no app) |
| `--proxy HOST:PORT` | muda o alvo do proxy (default `127.0.0.1:8080`) |
| `--no-reverse` | não configura `adb reverse` (use o IP real do proxy no `--proxy`) |
| `--apk ARQUIVO` | patcheia um APK fornecido em vez de extrair do device |
| `--attempts N` | número de tentativas do loop de retry (default 4) |
| `--keep` | preserva os arquivos de trabalho em `work/` |
| `--serial ID` | escolhe o aparelho quando há mais de um |

## Com cabo (padrão) vs sem cabo (WiFi)

O endereço do proxy é **gravado dentro do app na hora do build**, então você
escolhe o modo no `run`:

- **Com cabo (padrão):** `./frida-forge run <pkg>`
  O app manda o tráfego pra `127.0.0.1:8080` e o `adb reverse` faz a ponte pela
  USB até o Caido. **Só funciona com o cabo conectado.**

- **Sem cabo (WiFi):** `./frida-forge run <pkg> --wifi`
  Detecta o IP do Mac na rede (ex: `192.168.1.48`) e grava no app. O celular
  conecta direto nesse IP pela WiFi. **Requisitos:** celular e Mac na mesma
  rede WiFi, e o Caido escutando em `0.0.0.0:8080` (não em `127.0.0.1`).
  Equivale a `--no-reverse --proxy <IP-do-Mac>:8080`.

## Configuração do Caido

- Deixe o Caido escutando em `0.0.0.0:8080` (importante para o modo WiFi).
- Com `adb reverse` (padrão/cabo), o tráfego chega em `127.0.0.1:8080` pela USB.

## Como o pré-requisito "sem certificado" é atendido

O proxy (Caido) apresenta o próprio certificado TLS. Normalmente o app
rejeitaria por não confiar nessa CA. O agent injetado neutraliza o
`TrustManagerImpl` do Conscrypt (o validador padrão do Android moderno),
substitui o `SSLContext`/`HostnameVerifier` por permissivos e anula o
`CertificatePinner` do OkHttp — então o app aceita o certificado do proxy
**sem que você precise instalar a CA** no dispositivo.

## Detalhes de implementação (o que foi preciso acertar)

- **Frida 17 removeu o global `Java`.** O agent é um módulo ESM que importa
  `frida-java-bridge` e é empacotado com `frida-compile` num bundle único
  (`libforgescript.so`). Sem isso o script lança `ReferenceError: Java is not
  defined` e não roda.
- **Carga do gadget:** `System.loadLibrary` é injetado no `<clinit>` da classe
  `Application` (mais cedo que qualquer Activity). O gadget lê o config
  (`libforgeg.config.so`) e roda o agent por caminho relativo, resolvido ao lado
  da lib. Os 3 arquivos ficam em `lib/<abi>/` e o manifesto força
  `extractNativeLibs=true` para serem extraídos ao `nativeLibraryDir`.
- **Timing dos hooks:** proxy + Conscrypt entram cedo (`attachBaseContext`);
  os hooks que criam classes novas via `Java.registerClass` (trust-all,
  hostname verifier) e os do OkHttp entram na primeira atividade de rede, quando
  o contexto do app já existe.
- **`registerClass` no modo autônomo:** o Frida grava um DEX dinâmico num
  diretório bloqueado pelo SELinux → `Permission denied`. A ferramenta aponta
  `Java.classFactory.cacheDir` para o `code_cache` do próprio app (gravável).
- **Samsung/Secure Folder:** todas as operações `pm`/`install` usam `--user 0`.
- **Apps com splits (App Bundle):** puxa e reinstala todos os APKs (base +
  `split_config.*`) reassinados com a mesma chave via `install-multiple`.
- **Manifesto malformado no rebuild:** remove `<meta-data>` cujo `android:resource`
  aponta pra um recurso `@null` (o aapt2 vira referência nula → install rejeita) e
  os metadados injetados pela Play Store (`com.android.vending.*`, `com.android.stamp.*`).
- **Resiliência:** os APKs são extraídos uma vez (cache); se todas as tentativas
  falharem, o app original é reinstalado automaticamente.

## Testado

Validado end-to-end no app **NextFit** (`br.com.fitastic.appaluno`, React
Native) num Galaxy S20 FE (Android 13, arm64), sem root e sem CA instalada,
com o tráfego HTTPS chegando decriptado no Caido.

## Habilitar depuração USB (uma vez)

1. Configurações → Sobre o telefone → toque 7× em "Número da versão".
2. Opções do desenvolvedor → **Depuração USB** = ON.
3. Modo do cabo → **Transferência de arquivos (MTP)**.
4. Aceite o popup **"Permitir depuração USB"**.

## Observações

- Alguns apps usam ofuscação/anti-tamper pesado; se o gadget não carregar,
  rode com `--keep` e inspecione `work/<pkg>/` (manifesto, smali, logcat).
- Só use em apps que você tem autorização para testar.

## Licença

Distribuído sob a licença [MIT](LICENSE).
