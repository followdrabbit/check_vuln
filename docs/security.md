# Segurança e privacidade

Os limites de confiança são o inventário, as respostas externas, o cache local, os relatórios no disco e o navegador.

| STRIDE | Cenário | Controle |
|---|---|---|
| Spoofing | Resposta ou proxy falsificado | HTTPS com verificação TLS e CA corporativa configurável. Hosts fixos e redirecionamentos desativados. |
| Tampering | Arquivo, advisory ou cache manipulado | Inventário limitado, validação de identidade, schema de saída, valores PEP 440 e gravação atômica por arquivo. Proteja o diretório de cache com as permissões do sistema operacional. |
| Repudiation | Resultado sem rastreabilidade | SHA-256 do arquivo, identificador e horários de execução, evidência e status por fonte. |
| Information disclosure | Vazamento de inventário ou credenciais | Allowlist e exclusões avaliadas antes de sair à rede, segredos de ambiente, escopo por host, diagnósticos sem requisições brutas e relatório local sem telemetria. |
| Denial of service | Respostas excessivas, arquivos grandes, ZIP expansivo ou limitação de API | Limites de tamanho, planilha somente leitura, XML protegido, concorrência limitada, timeout e retries finitos. |
| Elevation of privilege | Execução via planilha, HTML, CSV ou caminho | Fórmulas XLSX tratadas como dados inválidos, sem shell. Conteúdo HTML via textContent, JSON escapado, CSP por hash, URLs HTTP(S), células CSV com prefixo de proteção e nomes de saída fixos. |

Trate inventários, cache e relatórios como dados corporativos. Use diretórios de saída e cache sob controle local, com permissões adequadas. O modo offline depende da integridade dos snapshots copiados. O hash do inventário documenta a entrada analisada. Os identificadores e URLs fornecidos pelos advisories podem aparecer no relatório e são dados de terceiros.

Depois de abrir um link oficial, o navegador passa a navegar no site externo. O HTML standalone só renderiza conteúdo local e restringe script e CSS a arquivos embutidos que correspondam aos hashes calculados na geração.
