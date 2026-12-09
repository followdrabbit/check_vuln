# Troubleshooting

- **Análise inconclusiva**. Abra Scan Errors e Data Sources ou use `--verbose`. Confira se existe uma fonte de detecção habilitada, se o pacote consta da allowlist, se houve falha remota ou se algum advisory possui intervalos sem interpretação disponível.
- **HTTP 401, 403 ou 429**. Confira credenciais e limites da fonte. A CLI respeita Retry-After até o máximo configurado. Um atraso superior ao máximo é registrado como falha de consulta.
- **Proxy ou certificado**. Configure o proxy e a CA corporativa por ambiente. Confirme que a cadeia de confiança e a rota HTTPS atendem às regras da organização.
- **Cache offline incompleto**. Faça uma execução online autorizada com `--cache` e a mesma configuração de consulta. Verifique o TTL e o diretório do cache. Registros fora da cobertura permanecem inconclusivos.
- **Versões no XLSX**. Armazene-as como texto na planilha ativa para preservar zeros e segmentos. A ferramenta registra células numéricas ou fórmulas como inválidas.
- **Código 2**. A política encontrou ao menos um achado no limiar inclusivo de severidade. Os relatórios ainda são gravados.
- **Erro de saída**. Confira as permissões do diretório e o espaço livre. Um inventário com o mesmo caminho de um relatório é protegido contra sobrescrita.
- **NVD, GitHub e inventários grandes**. Use cache ou execute com menos fontes opcionais conforme sua política de cobertura. Cada fonte tem limites próprios.
