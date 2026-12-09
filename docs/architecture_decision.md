# Decisão arquitetural

| Opção | Precisão, lote e metadados | Operação e licença |
|---|---|---|
| [OSV API](https://google.github.io/osv.dev/post-v1-querybatch/) | Nome PyPI e versão exata, lote posicional e detalhes estruturados | HTTPS público, sem instalação. Projeto Apache-2.0, dados de múltiplas origens |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Python, inventários em lote e inteligência OSV | Binário adicional, Apache-2.0 |
| [pip-audit](https://github.com/pypa/pip-audit) | Auditoria Python, PyPI/OSV, requisitos e ambientes | CLI adicional, Apache-2.0 |
| [Dependency-Check](https://github.com/dependency-check/DependencyCheck) | Lotes orientados a componentes e CPE. Correspondência Python menos direta | Java e atualização NVD, Apache-2.0 |
| [Dependency-Track](https://owasp.org/projects/dependency-track/) | Análise contínua de SBOM por componente e PURL | Serviço persistente e API autenticada, Apache-2.0 |
| [Trivy](https://github.com/aquasecurity/trivy) | Artefatos Python e imagens em lote com base agregada | Binário e atualização de base, Apache-2.0 |
| [GitHub Advisory Database](https://github.com/github/advisory-database) | Intervalos PyPI, patches, CWE, aliases e CVSS, REST paginado | Dados CC-BY-4.0 e token opcional |

O OSV atende à detecção principal sem componentes externos. O cliente verifica localmente intervalos PyPI com PEP 440. GitHub complementa a cobertura quando habilitado. A precisão depende da cobertura e qualidade dos registros publicados.
