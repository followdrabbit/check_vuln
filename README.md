# Python Dependency Vulnerability Analyzer

CLI standalone para identificar vulnerabilidades conhecidas em inventários Python. Informe nomes e versões instaladas em TXT, CSV, JSON ou XLSX. O OSV fornece a detecção principal e os resultados incluem evidências, cobertura por fonte, prioridade de remediação, candidatos a atualização e relatórios HTML e JSON.

## Instalação

Requer Python 3.11 ou superior. A validação desta entrega foi feita com o Python 3.15.3 disponível no workspace. As dependências da ferramenta são HTTPX, Packaging, OpenPyXL, defusedxml, cvss e jsonschema. Os pacotes dos inventários são analisados por nome e versão.

**Windows — PowerShell ou CMD**

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe main.py --input examples/dependencies.csv
```

**Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python main.py --input examples/dependencies.csv
```

Os exemplos seguintes assumem que o ambiente virtual está ativo ou que o comando usa o caminho de seu interpretador.

## Uso

```text
python main.py --input examples/dependencies.txt --output reports
python main.py --input examples/dependencies.xlsx --providers osv,github,nvd,kev,epss,pypi
python main.py --input examples/dependencies.json --fail-on high --strict --format json
python main.py --input examples/dependencies.csv --cache
python main.py --input examples/dependencies.csv --offline
python main.py --input examples/dependencies.csv --config config.example.toml
python main.py --help
```

| Formato | Conteúdo |
|---|---|
| TXT e requirements.txt | Um pin exato por linha, como `requests==2.28.1`. Aceita comentários e linhas vazias. |
| CSV | Cabeçalho com package e version. Delimitadores vírgula, ponto e vírgula, tabulação ou barra vertical. |
| JSON | Array de objetos como `{"package":"requests","version":"2.28.1"}`. |
| XLSX | Planilha ativa com cabeçalhos e versões armazenadas como texto. |

As colunas aceitam aliases em português e inglês listados em [inventory.py](src/dependency_analyzer/inventory.py). O parser mantém as grafias originais das entradas textuais e aceita UTF-8 com BOM. Restrições de versão, marcadores e referências diretas precisam ser resolvidos antes da análise. O scanner deduplica por nome normalizado e igualdade PEP 440, mantendo versões distintas.

## Configuração e privacidade

A precedência é CLI, variáveis `DVA_*`, TOML e padrão. Consulte [config.example.toml](config.example.toml). Use `DVA_PROVIDERS=osv,kev,epss` como lista de ambiente. O padrão ativa OSV, KEV e EPSS. GitHub, NVD e PyPI podem ampliar a cobertura com tráfego adicional. A política de severidade usa `fail_on` e o limiar EPSS usa `epss_threshold`. Use `verbose` para mostrar diagnósticos de fontes ou `quiet` para suprimir o resumo.

Para inventários sensíveis, configure `allowlist` com os nomes públicos autorizados e `private_patterns` com padrões sobre nomes normalizados. O filtro é aplicado antes das consultas. Se as listas estiverem vazias, os nomes válidos podem ser enviados aos providers habilitados. Consulte [envios por fonte](docs/data_sources.md).

Configure `GITHUB_TOKEN` e `NVD_API_KEY` no ambiente da execução ou no arquivo `.env` do diretório em que o comando é executado. As variáveis do processo têm precedência. Use uma atribuição `CHAVE=valor` por linha, com aspas opcionais. Em execuções online, a CLI informa a origem das credenciais das fontes habilitadas sem mostrar os valores. A aceitação das credenciais é avaliada durante as consultas.

A CLI mostra a etapa, o provedor, a barra de progresso e o tempo decorrido. Durante consultas demoradas, o indicador é atualizado aproximadamente a cada cinco segundos. Use `--verbose` para ver os erros por fonte no resumo ou `--quiet` para ocultar o progresso e o resumo.

Para proxy e certificados, configure `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` e, quando aplicável, `SSL_CERT_DIR` no ambiente do processo. O arquivo PEM de CA deve conter as raízes necessárias pela organização.

O cache opcional armazena respostas em `.analyzer-cache`, com TTL de 24 horas por padrão. Use o mesmo conjunto de fontes, inventário e configuração de lote para reproduzir as chaves offline. O modo offline consulta exclusivamente o cache local dentro do TTL. O relatório registra a resposta em cache mais antiga por fonte. Um cache ausente, expirado ou com resposta inválida deixa a cobertura incompleta.

## Interpretação e automação

| Status | Interpretação |
|---|---|
| VULNERABLE | Existe evidência aplicável à identidade e à versão informadas. |
| NO_KNOWN_VULNERABILITIES | As fontes de detecção habilitadas concluíram a consulta sem achados aplicáveis. |
| INCONCLUSIVE | A evidência ficou incompleta ou a política de privacidade excluiu o pacote. |
| INVALID_INPUT | O nome ou a versão não pôde ser validado. |
| PACKAGE_NOT_FOUND | O PyPI público retornou 404 e a detecção concluída não localizou vulnerabilidades. Pode representar um pacote privado. |
| UNSUPPORTED_INPUT | A especificação precisa de resolução ou outro formato de inventário. |

O HTML funciona direto do disco, com tema escuro e claro, filtros, gráficos, paginação, referências, impressão e exportação CSV. O JSON inclui todos os resultados e é validado pelo [schema 1.0.0](schemas/report.schema.json). Por padrão, os arquivos são escritos em `reports/`. A execução substitui relatórios anteriores com os mesmos nomes no diretório selecionado.

Códigos de saída em ordem de precedência:

| Código | Condição |
|---|---|
| 1 | Erro fatal de entrada, configuração ou geração de relatório. |
| 2 | Um achado atingiu o limiar inclusivo de `--fail-on`. |
| 3 | Detecção inconclusiva ou parcial. `--strict` inclui erros de entrada e enriquecimento. |
| 0 | A execução concluiu dentro dos critérios configurados. |

Consulte a [metodologia](docs/methodology.md) para as regras de CVSS, EPSS, KEV e remediação. A recomendação de versão depende das evidências e da cobertura observadas. Valide compatibilidade em seu ambiente antes de atualizar.

## Arquitetura e testes

`main.py` inicia a CLI em `src/dependency_analyzer/`. Os módulos separam inventário, configuração, transporte HTTP e cache, fontes, correspondência, inteligência, orquestração e relatórios. O JSON Schema fica em `schemas/`, os inventários em `examples/` e a suíte em `tests/`.

```text
python -m pip install -r requirements-dev.txt
python -m pytest --cov=dependency_analyzer --cov-report=term-missing
ruff check .
ruff format --check .
```

A suíte padrão usa respostas simuladas e arquivos temporários. Para verificar o contrato real do OSV com o inventário público de exemplo, defina `DVA_LIVE_TESTS=1` e execute `python -m pytest -m live`.

Gere os relatórios demonstrativos com `python examples/generate_demo.py`. O [HTML demonstrativo](examples/demo/dependency_vulnerability_report.html) e o [JSON demonstrativo](examples/demo/dependency_vulnerability_report.json) usam exclusivamente respostas simuladas e trazem indicação de demonstração.

Veja a [arquitetura](docs/architecture.md), a [decisão sobre scanners](docs/architecture_decision.md), a [modelagem STRIDE](docs/security.md) e o [troubleshooting](docs/troubleshooting.md).
