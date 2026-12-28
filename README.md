# OpenSourceIT SafeInstall

Substitui o hábito de fazer `curl … | sudo bash`. O SafeInstall descarrega o
script, guarda-o em quarentena, analisa-o e só o executa depois de uma
aprovação escrita no terminal. Nunca classifica um script como "seguro": o
resultado é sempre `REVIEW` ou `BLOCKED`.

## Instalação

Os pacotes estão na [página de Releases](../../releases/latest), com os respetivos
hashes em `SHA256SUMS`.

| Sistema | Ficheiro | Scripts que executa |
|---|---|---|
| Debian, Ubuntu e derivados | `safe-install_VERSAO_all.deb` | sh, bash, dash, zsh, ksh, Python, Perl |
| macOS (Apple Silicon) | `safe-install-macos-arm64.tar.gz` | os mesmos |
| macOS (Intel) | `safe-install-macos-x64.tar.gz` | os mesmos |
| Windows 10/11 (64 bits) | `safe-install-windows-x64.msi` | PowerShell (`.ps1`) |

### Debian e Ubuntu

```bash
sudo apt install ./safe-install_*_all.deb
```

Se já usou o `install.sh`, apague `/usr/local/bin/safe-install`; caso contrário,
essa cópia continua a ser usada em vez da do pacote.

### macOS

```bash
tar -xzf safe-install-macos-*.tar.gz
sudo mkdir -p /usr/local/bin
sudo install -m 755 safe-install /usr/local/bin/safe-install
brew install clamav gnupg
```

O ClamAV e o GnuPG são opcionais; sem eles, essas verificações aparecem como não
feitas. O ClamAV precisa ainda de ser configurado e de descarregar a base de dados
com `freshclam`.

### Windows

Abra o ficheiro `.msi` para instalar. É preciso autorização de administrador: o
programa fica em `C:\Program Files\SafeInstall` e o comando é acrescentado ao `PATH`.
Depois abra um Terminal novo, sem privilégios de administrador:

```powershell
safe-install https://site.com/install.ps1
```

A análise usa o Microsoft Defender e também o ClamAV, se estiver instalado. Para
scripts de Linux, use a versão `.deb` dentro do WSL.

Para atualizar, abra o `.msi` da versão nova. Para remover, use Definições >
Aplicações; a quarentena e o registo não são apagados.

### Avisos do macOS e do Windows

Os programas não têm assinatura digital paga da Apple nem da Microsoft, por isso o
Gatekeeper ou o SmartScreen podem avisar ou impedir a primeira execução. Confirme
primeiro o hash com o `SHA256SUMS`. Se preferir não confiar no binário, execute o
código-fonte: `python3 safe_install.py` (precisa do pacote `requests`).

### A partir do código, em Debian e Ubuntu

```bash
sudo ./install.sh
```

O instalador trata das dependências, do comando `safe-install`, das pastas de
configuração e da chave do VirusTotal, que é pedida, testada e guardada. Repita-o
para atualizar o programa ou mudar a chave.

O `cosign` é opcional e só é preciso para verificar assinaturas Cosign.

### Chave do VirusTotal

Obtém-se em <https://www.virustotal.com> (perfil > API key). Sem chave, o
SafeInstall funciona, mas avisa que o VirusTotal não foi consultado. Confirme se os
termos da chave gratuita permitem o uso que lhe vai dar.

Se instalou um dos pacotes, este comando pede a chave, testa-a e guarda-a para a
conta atual:

```bash
safe-install --set-vt-key
```

No Windows fica em `%APPDATA%\SafeInstall\vt_api_key`. O `install.sh` guarda-a em
dois sítios, só com leitura para o dono:

| Quem executa | Ficheiro |
|---|---|
| root / `sudo` | `/etc/safeinstall/vt_api_key` |
| utilizador que instalou | `~/.config/safeinstall/vt_api_key` |

Outros utilizadores têm de criar o ficheiro na sua própria pasta ou usar a variável
`VT_API_KEY`.

## Utilização

```bash
safe-install https://site.com/install.sh
```

O script é executado com a conta que correu o `safe-install`. Use `sudo` só se o
script precisar mesmo de root.

| Opção | Efeito |
|---|---|
| `--set-vt-key` | Pede e guarda a chave do VirusTotal, sem analisar nada |
| `--check-only` | Analisa e nunca executa |
| `--sha256 HASH` | Bloqueia se o hash for diferente |
| `--signature URL` | Endereço da assinatura (por omissão, procura ao lado do script) |
| `--gpg-key FICHEIRO` | Exige uma assinatura GPG válida desta chave |
| `--cosign-key FICHEIRO` | Exige uma assinatura Cosign válida desta chave |
| `--cosign-identity ID --cosign-issuer URL` | Exige uma assinatura Cosign *keyless* desta identidade |
| `-- ARGUMENTOS` | Tudo o que vem depois de `--` é passado ao script |

## O que bloqueia a execução

- Qualquer deteção do VirusTotal (mesmo 1 motor), do ClamAV ou do Microsoft Defender.
- Assinatura inválida, expirada ou revogada.
- Hash diferente do indicado em `--sha256`.
- Assinatura exigida (`--gpg-key`, `--cosign-*`) em falta ou não verificada.

Não existe opção para ignorar um bloqueio nem para aprovar automaticamente. Sem
terminal interativo, nada é executado.

Uma verificação que não foi possível fazer (sem chave, sem rede, ClamAV sem base
de dados) aparece como aviso, nunca como `Clean`.

## Assinaturas GPG

Uma assinatura só conta como válida se vier de uma chave em que confia. Ponha as
chaves públicas em `/etc/safeinstall/trusted-keys/` ou
`~/.config/safeinstall/trusted-keys/` (no Windows,
`%APPDATA%\SafeInstall\trusted-keys\`). Obtenha-as por um canal diferente do site
do script. Uma chave nessa pasta é aceite para scripts de qualquer site; para
exigir uma chave concreta, use `--gpg-key`.

## Onde ficam os dados

`/var/lib/safeinstall/` para root, `~/.local/share/safeinstall/` para os outros.
No Windows, `%LOCALAPPDATA%\SafeInstall\`:

- `quarantine/`: os ficheiros descarregados, só de leitura. Cada vez que o
  `safe-install` corre, apaga definitivamente os que têm mais de 30 dias
  (`QUARANTINE_DAYS` em `safe_install.py`). Se não voltar a ser usado, nada é
  apagado.
- `audit.log`: uma linha JSON por evento (`checked`, `blocked`, `not_approved`,
  `declined`, `approved`, `executed`, `execution_failed`, `purged`,
  `error`). Se o registo não puder ser escrito, o script não é executado.

## Códigos de saída

`2` erro, `3` bloqueado, `4` não aprovado. Se o script for executado, é devolvido
o código do próprio script.

## Limites

- **No Windows, evite um terminal de administrador.** A quarentena é a mesma com e
  sem privilégios, por isso outro programa da sua conta poderia alterar os ficheiros.
- **Só o ficheiro descarregado é analisado.** Se o script for buscar mais código,
  esse código não é verificado. Há avisos para os padrões mais comuns, mas são
  fáceis de contornar.
- **Não há sandbox.** Depois de aprovado, o script tem todas as permissões da conta.
- **O VirusTotal é consultado apenas pelo hash.** O ficheiro nunca é enviado, por
  isso scripts novos ou pouco comuns aparecem como `Unknown`.
- **Root pode alterar o registo.** Para auditoria a sério, envie-o para outra máquina.
- **Não impede ninguém de usar `curl … | bash`.** Ver abaixo.

## Bloquear a execução direta de conteúdo remoto

O SafeInstall não faz isto, porque a shell executa o `curl | bash` sem passar por
ele. Medidas possíveis, da mais simples para a mais forte:

1. Regras `sudoers` que só permitam `safe-install` em vez de `sudo bash`.
2. Um proxy de saída que só aceite domínios aprovados.
3. `fapolicyd`, que controla que programas e scripts podem ser executados. Não vê
   o conteúdo recebido por *pipe*, por isso complementa as outras medidas.

Um *alias* ou *hook* na shell ajuda a evitar distrações, mas não é uma barreira
de segurança.

## Testes

```bash
/usr/bin/python3 -m unittest -v
```

## Desenvolvimento

```bash
/usr/bin/python3 -m unittest -v
packaging/build-deb.sh
```

O GitHub Actions testa e cria os pacotes dos três sistemas em cada alteração. Para
publicar uma versão, atualize `VERSION` em `safe_install.py` e envie a tag
correspondente (por exemplo, `v0.1.0`).

## Licença

[MIT](LICENSE)
