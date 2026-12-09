# Arquitetura

1. A CLI combina configuração e valida o arquivo como um inventário delimitado, uma lista JSON ou um XLSX limitado.
2. O parser cria um modelo tipado por registro aceito, deduplica versões equivalentes e calcula SHA-256 do arquivo.
3. O scanner aplica os filtros de privacidade antes das consultas, resolve identificadores OSV em paralelo e verifica as evidências de versão.
4. O correlator agrupa aliases explícitos e mantém uma ocorrência por identidade de vulnerabilidade, pacote e versão.
5. As fontes complementares enriquecem achados, e o scanner reconsulta candidatos de atualização.
6. O gerador valida o relatório pelo schema e grava HTML autocontido e JSON com substituição atômica por arquivo.

O OSV é consultado em lotes de 200 por padrão. Os limites locais são configuráveis, com 10 mil registros, entrada de 32 MiB e respostas de 16 MiB por padrão. GitHub por nome, NVD por CVE e PyPI por pacote podem aumentar muito o tempo de execução. Para inventários grandes, priorize OSV e enriquecimento em lote por EPSS, reaproveite cache e avalie a janela de execução dos providers opcionais.

O cache é file-based, indexado por digest da requisição e usa TTL. Pode ser copiado entre máquinas confiáveis para análise offline. A ferramenta não inclui sincronização de snapshot integral nem verificação criptográfica da proveniência do cache.
