# Fontes de dados

| Fonte | Finalidade e dados enviados | Contrato |
|---|---|---|
| OSV | Nome PyPI, ecossistema e versão exata em lote, depois identificadores de advisories | [Consulta em lote](https://google.github.io/osv.dev/post-v1-querybatch/) e [schema OSV](https://ossf.github.io/osv-schema/) |
| GitHub | Nome do pacote, ecossistema pip e parâmetros de paginação | [Global advisories](https://docs.github.com/en/rest/security-advisories/global-advisories) |
| NVD | Identificador CVE conhecido | [Vulnerabilities API](https://nvd.nist.gov/developers/vulnerabilities) |
| CISA KEV | Download do catálogo público, sem atributos do inventário | [Catálogo KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| FIRST EPSS | Lotes de identificadores CVE conhecidos | [EPSS API](https://api.first.org/epss/) |
| PyPI | Nome do projeto para metadados de releases públicos | [PyPI JSON API](https://docs.pypi.org/api/json/) |

O relatório distingue detecção e enriquecimento. Nenhuma fonte recebe caminho de arquivo ou nome de sistema interno. O NVD é usado somente por CVE, e a evidência de aplicabilidade permanece vinculada a OSV ou GitHub. GitHub e NVD admitem credenciais opcionais de ambiente. O status de uma fonte pode ficar como NOT_QUERIED quando faltam entradas elegíveis.
