# Metodologia

A identidade usa o ecossistema PyPI, o nome PEP 503 e a versão PEP 440. O OSV recebe a versão exata, e a ferramenta verifica o advisory completo antes de registrar uma vulnerabilidade. Para OSV, versões enumeradas e intervalos ECOSYSTEM são evidências cumulativas. O início é inclusivo. Fixed e limit são fronteiras exclusivas, e last_affected é inclusivo. Intervalos descontínuos são unidos. Ranges Git dependem da enumeração de versões. Ranges que não possam ser interpretados deixam sinalização de cobertura parcial. O GitHub usa os especificadores de versão do respectivo pacote. Retiradas são excluídas dos achados ativos.

Aliases explícitos são correlacionados transitivamente e um CVE é preferido como identificador principal. Na ausência de CVE, GHSA e PYSEC têm precedência sobre outros identificadores. A contagem única independe de quantas versões são afetadas. Cada relação pacote e versão com a vulnerabilidade conta como uma ocorrência. O resumo de severidade usa ocorrências. Se as fontes divergem sobre o mesmo alias e versão, o relatório preserva o achado confirmado e sinaliza a divergência.

A seleção de CVSS prefere 4.0, 3.1, 3.0 e 2.0, nessa ordem. Dentro da mesma versão, usa o maior score, com desempate determinístico por fonte e vetor. Os scores e vetores disponíveis são preservados. Vetores OSV são convertidos em score base pela biblioteca cvss. CVSS 3.x e 4 usam Critical a partir de 9, High de 7, Medium de 4, Low a partir de 0,1 e None em zero. CVSS v2 usa High de 7, Medium de 4 e Low abaixo de 4. Ausência de score resulta em Unknown.

EPSS estima a probabilidade de exploração nos próximos 30 dias. O maior score disponível entre CVEs aliases é apresentado com percentil e data correspondentes. KEV registra evidência conhecida de exploração. A data e o prazo da CISA são referências para contextualizar a remediação.

| Prioridade | Primeira condição aplicável |
|---|---|
| P0 | CVE presente no CISA KEV |
| P1 | Critical ou High com EPSS de pelo menos 10% |
| P2 | Demais achados High ou Medium |
| P3 | Low ou None |
| UNASSESSED | Dados insuficientes |

O limiar EPSS é configurável. A disponibilidade de fix orienta a recomendação, sem desconto na urgência. O scanner considera até 20 fronteiras corrigidas estáveis acima da versão instalada e verifica cada candidata em todas as fontes de detecção habilitadas. A recomendação usa a menor candidata confirmada. Quando o PyPI está habilitado, também exige artefato público com indicação de não retirado. A ausência de candidata confirmada fica explícita.

O inventário oferece visibilidade sobre versões declaradas. Alcançabilidade, resolução transitiva, compatibilidade de atualização, exposição e impacto no negócio exigem dados adicionais. Lacunas na base de advisories continuam possíveis.
