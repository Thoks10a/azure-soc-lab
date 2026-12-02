# Lab SOC no Azure: detecção de força bruta SSH com Microsoft Sentinel

Lab prático de **Blue Team**: uma VM Linux no Azure envia seus logs de autenticação para o **Log Analytics**, uma regra do **Microsoft Sentinel** detecta tentativas de força bruta no SSH e gera um **incidente**, que é investigado e fechado no portal do **Microsoft Defender**.

Todo o ataque foi **simulado e autorizado**, a partir do meu próprio IP, contra uma VM criada só para este lab.

**Resultado:** o ataque simulado (5 usuários inválidos em menos de 5 minutos) foi detectado, gerou um incidente com as entidades de IP e host mapeadas e classificado em MITRE ATT&CK **T1110 (Brute Force)**, e foi triado e fechado como teste de segurança.

---

## Arquitetura

```mermaid
flowchart LR
    A["Atacante simulado<br/>(meu PC)"] -- "SSH com usuários inválidos" --> NSG
    subgraph Azure["Azure (rg-lab-soc)"]
        NSG["NSG<br/>SSH só do meu IP"] --> VM["vm-soc-01<br/>Ubuntu + Azure Monitor Agent"]
        VM -- "DCR: Syslog LOG_AUTH/AUTHPRIV" --> LAW["Log Analytics<br/>low-lab-soc"]
        LAW --> SEN["Microsoft Sentinel<br/>regra agendada (KQL)"]
    end
    SEN -- "alerta" --> INC["Incidente no<br/>portal do Defender"]
    INC --> AN["Analista:<br/>investiga e fecha"]
```

## Tecnologias

| Componente | Uso no lab |
| --- | --- |
| Azure Virtual Machine (Ubuntu, B2ats v2) | Alvo do ataque simulado |
| Network Security Group (NSG) | Restringir o SSH ao meu IP (menor privilégio) |
| Azure Monitor Agent + Data Collection Rule | Coletar só os logs de autenticação |
| Log Analytics | Armazenar e consultar os logs com KQL |
| Microsoft Sentinel | Regra de detecção agendada e criação de incidentes |
| Portal do Microsoft Defender | Investigação e fechamento do incidente |

---

## Passo a passo

### 1. Rede com menor privilégio
NSG associado à subnet com a regra `Allow-SSH-MeuIP`: porta 22/TCP liberada apenas para o meu IP (`/32`). Todo o resto cai na regra padrão `DenyAllInBound`. A VM foi criada sem NSG na placa de rede, para que o controle de acesso ficasse em um único lugar.

![Regra do NSG](imagens/01-nsg-regra-ssh.png)

### 2. Coleta de logs (Data Collection Rule)
A DCR coleta do Syslog apenas as *facilities* `LOG_AUTH` e `LOG_AUTHPRIV` (logins, sudo, SSH) e envia para o workspace `low-lab-soc`. Coletar só o necessário reduz ruído e custo.

![Fonte de dados da DCR](imagens/02a-dcr-fonte.png)
![Destino da DCR](imagens/02b-dcr-destino.png)
![JSON da DCR](imagens/02c-dcr-json.png)

### 3. Controle de custo
Limite diário de **0,1 GB/dia** no workspace: se algo gerar log demais, a ingestão para em vez de consumir o crédito da assinatura.

![Limite diário](imagens/03-limite-diario.png)

### 4. Consultas KQL
Primeiro, extraí usuário e IP das mensagens de "Invalid user" ([01-invalid-user.kql](queries/01-invalid-user.kql)):

![Consulta de usuários inválidos](imagens/04-query-invalid-user.png)

Depois, a lógica de detecção: 3 ou mais usuários inválidos do mesmo IP em uma janela curta ([02-forca-bruta-ssh.kql](queries/02-forca-bruta-ssh.kql)):

```kusto
Syslog
| where SyslogMessage startswith "Invalid user"
| parse SyslogMessage with "Invalid user " Usuario " from " IP " port " *
| summarize Tentativas = count(), Usuarios = make_set(Usuario),
            Inicio = min(TimeGenerated), Fim = max(TimeGenerated) by IP, Computer
| where Tentativas >= 3
```

![Consulta de força bruta](imagens/05-query-forca-bruta.png)

### 5. Regra de detecção no Sentinel
Regra de consulta agendada **"Forca bruta SSH - usuario invalido"**:

| Configuração | Valor |
| --- | --- |
| Severidade | Média |
| MITRE ATT&CK | Credential Access (TA0006) · Brute Force (T1110) |
| Agendamento | A cada 5 minutos, olhando os últimos 10 minutos |
| Limite de alerta | Mais de 0 resultados |
| Entidades | IP → Address = `IP` · Host → HostName = `Computer` |
| Incidentes | Criados a partir dos alertas, agrupados quando as entidades coincidem |

![Regra ativa](imagens/06a-regra-lista.png)
![Lógica da regra](imagens/06b-regra-logica.png)
![Mapeamento de entidades](imagens/07-entity-mapping.png)

### 6. Ataque simulado e investigação
Do meu PC, 5 tentativas seguidas com usuários inexistentes (`ssh teste1@<IP-da-VM>` até `teste5`).

O incidente foi criado com os dois alertas agrupados e com o grafo ligando o IP de origem à VM:

![Incidente com entidades](imagens/08-incidente-entidades.png)

**Triagem:**
1. Incidente atribuído a mim e status alterado para ativo
2. Entidades: IP de origem conhecido (o meu) e host `vm-soc-01`
3. Usuários tentados (`teste1` a `teste5`) não existem na VM
4. Nenhum login bem-sucedido do IP no período ([03-logins-com-sucesso.kql](queries/03-logins-com-sucesso.kql))
5. Fechado como **Informational, expected activity → Security testing**

![Incidente resolvido](imagens/09a-incidente-resolvido.png)
![Detalhes do incidente](imagens/09b-incidente-detalhes.png)

### 7. Limpeza
Todos os recursos foram apagados ao final, incluindo o grupo `LogAnalyticsDefaultResources`, criado automaticamente pelo Azure. Só restou o Network Watcher, que é gratuito.

![Limpeza](imagens/10-limpeza.png)

---

## Problemas encontrados e como resolvi

| Problema | Causa | Solução |
| --- | --- | --- |
| Erro `RequestDisallowedByAzure` ao criar recursos no Brasil | A assinatura Azure for Students tem a política `sys.regionrestriction`, que limita as regiões permitidas | Consultei a atribuição "Allowed resource deployment regions" e usei uma região permitida (North Central US) |
| Erro "host name contains invalid characters" | O nome da VM vira hostname, e o Linux não aceita `_` | Padronizei os nomes com hífen (`vm-soc-01`) |
| Cada tentativa contada duas vezes | `has` não diferencia maiúsculas e pegava também "Connection reset by invalid user" | Troquei por `startswith "Invalid user"` |
| Consulta alterada sem eu perceber | O autocompletar do editor trocou `IP` pelo nome de uma tabela e adicionou linhas | Passei a colar a consulta inteira e usar Esc nas sugestões |
| Consulta de força bruta sem resultado | Só 2 tentativas, abaixo do limite de 3 | Simulei 5 tentativas seguidas |
| Incidentes "sumidos" | Filtros padrão da fila de incidentes | Limpei os filtros e ordenei por data de criação |
| Dois incidentes para o mesmo ataque | A regra roda a cada 5 min olhando 10 min, então as mesmas tentativas apareciam em duas execuções | Ativei o agrupamento de alertas por entidades |
| Incidente sem entidades | Mapeamento de entidades ausente na regra | Mapeei IP e Host; o incidente seguinte veio com o grafo completo |

## Aprendizados
- **Plano de controle x sistema operacional:** o Log de Atividades do Azure mostra quem criou ou alterou a VM; o que acontece dentro dela (logins, SSH) só aparece com um agente coletando os logs do Linux.
- **Engenharia de detecção** vai além de a consulta "funcionar": contagem em dobro gera falso positivo, janela sobreposta gera duplicidade e falta de entidades atrapalha a investigação.
- **Custo é parte do desenho:** coletar só `auth`, definir limite diário, usar a avaliação gratuita do Sentinel e apagar tudo no final.
- O Sentinel está migrando do portal do Azure para o **portal do Defender**, onde os alertas são correlacionados em incidentes.

## Próximos passos
- Playbook (Logic App) para bloquear o IP no NSG automaticamente
- Detecção de login bem-sucedido logo após uma sequência de falhas
- Mesmo lab com logs do Microsoft Entra ID (sign-in logs)
