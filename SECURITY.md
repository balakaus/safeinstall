# Security policy

**English** | [Português](#política-de-segurança)

## Reporting a vulnerability

Please do not open a public issue. Report it privately here:

**<https://github.com/balakaus/safeinstall/security/advisories/new>**

Include, if you can:

- the version (`safe-install --version`) and the operating system;
- the steps, or a harmless script, that reproduce the problem;
- what an attacker could achieve with it.

Remove your VirusTotal key and any other secret from logs before sending them.

SafeInstall is maintained in spare time, so there is no guaranteed response time.
Please keep the problem private until a fix is published. You will be credited in the
advisory unless you prefer otherwise.

## Supported versions

Only the [latest release](https://github.com/balakaus/safeinstall/releases/latest)
receives security fixes.

## What counts as a vulnerability

For example:

- a script being run without the approval word typed at a terminal, or despite a block;
- the script that runs being different from the one that was analysed;
- a failed or skipped check shown as `Clean`, or an untrusted signature shown as `Valid`;
- a download over anything other than HTTPS;
- a downloaded file or server response that runs code during the analysis, writes
  outside the quarantine or hides content in the report;
- the VirusTotal key being exposed to other users or to the script.

## What does not

These are known [limitations](README.md#limitations), not vulnerabilities:

- malware that VirusTotal, ClamAV or Microsoft Defender does not detect;
- code that an approved script downloads later, or evasion of the pattern warnings;
- what a script does after being approved: there is no sandbox;
- root altering the log or the quarantine.

For a false positive, contact the antivirus vendor. Other bugs can go in a
[public issue](https://github.com/balakaus/safeinstall/issues).

---

# Política de segurança

Não abra uma *issue* pública. Relate a vulnerabilidade em privado, em português ou
inglês:

**<https://github.com/balakaus/safeinstall/security/advisories/new>**

Indique a versão (`safe-install --version`), o sistema operativo, os passos para
reproduzir o problema e o que um atacante conseguiria fazer. Retire dos registos a
chave do VirusTotal e outros segredos.

O projeto é mantido em tempo livre, por isso não há prazo de resposta garantido.
Mantenha o problema privado até haver uma correção. Só a versão mais recente recebe
correções de segurança.

Os [limites conhecidos](README.pt.md#limites), como malware que os antivírus não
detetam ou aquilo que um script faz depois de aprovado, não são vulnerabilidades.
