# **Ataques coordenados por AI Agents: como proteger aplicações contra a nova geração de ataques automatizados**

**Como agentes de AI estão transformando o reconhecimento e a exploração de vulnerabilidades e quais práticas de segurança aplicar na Edge para proteger aplicações, APIs e infraestrutura.**

## **O que mudou nos ataques automatizados?**

Ferramentas de pentest baseadas em Large Language Models (LLMs) estão mudando a forma como vulnerabilidades são identificadas e exploradas. Em vez de executar apenas scripts e assinaturas predefinidas, esses sistemas coordenam agentes especializados que reconhecem ambientes, identificam serviços expostos, testam vulnerabilidades e adaptam suas próximas ações conforme os resultados encontrados.

Um exemplo dessa nova geração é o ARTEX, um framework de pentest baseado em agentes de AI. Sua arquitetura permite combinar ferramentas tradicionais de segurança, coordenar tarefas e executar diferentes etapas de reconhecimento e exploração em paralelo.

O problema não está apenas no volume de requisições. Esses frameworks conseguem conectar descobertas de diferentes etapas de um ataque, transformando informações aparentemente isoladas em caminhos de exploração.

Uma aplicação pode receber uma sequência de requisições que individualmente parecem inofensivas, mas que, quando analisadas em conjunto, representam reconhecimento, enumeração e preparação para exploração.

Para as equipes de segurança, isso muda a dinâmica de defesa. Regras baseadas apenas em assinaturas conhecidas e análise manual deixam lacunas diante de ferramentas capazes de adaptar seus padrões de execução continuamente.

Neste artigo, vamos analisar como esses ataques funcionam e quais práticas devem ser adotadas para proteger aplicações utilizando a infraestrutura distribuída da Azion.

## **Como funcionam os orquestradores de pentest com AI?**

Os orquestradores de pentest utilizam agentes de AI para executar diferentes etapas de um processo de reconhecimento e exploração.

Uma operação pode envolver:

1. **Reconhecimento:** identificar domínios, endereços IP, aplicações, serviços e tecnologias expostas.  
2. **Enumeração:** descobrir endpoints, parâmetros, diretórios e recursos disponíveis.  
3. **Identificação de vulnerabilidades:** procurar configurações incorretas, falhas de autenticação e comportamentos inesperados.  
4. **Validação:** testar hipóteses e confirmar se uma vulnerabilidade pode ser explorada.  
5. **Exploração:** combinar vulnerabilidades e credenciais para obter acesso.  
6. **Pós-exploração:** investigar permissões, persistência e possibilidades de movimentação lateral.

O diferencial é a capacidade de conectar essas etapas. Um agente pode identificar um endpoint administrativo exposto, outro investigar seu mecanismo de autenticação e um terceiro testar possibilidades de exploração.

Essa arquitetura introduz três mudanças importantes:

* **Paralelismo:** múltiplos agentes investigam diferentes partes do ambiente simultaneamente.  
* **Adaptação:** os próximos passos dependem dos resultados encontrados.  
* **Escala:** um operador pode coordenar operações contra diferentes aplicações e organizações ao mesmo tempo.

Nesse cenário, a defesa precisa considerar não apenas a vulnerabilidade inicial, mas também o impacto que uma credencial comprometida ou um serviço exposto pode causar.

## **Como proteger aplicações contra ataques coordenados por AI?**

Uma estratégia eficiente precisa atuar em diferentes etapas do ciclo de ataque. Bloquear uma assinatura conhecida não é suficiente quando o atacante consegue alterar requisições, distribuir origens e combinar descobertas automaticamente.

Na Azion, a estratégia deve combinar proteção da origem, inspeção de aplicações, gerenciamento de bots, controle de tráfego e observabilidade.

## **1\. Elimine o acesso direto à origem com Origin Shield**

\<text\>**Prioridade: impedir que atacantes contornem os controles de segurança da Edge.**\</text\>

Uma das primeiras medidas de hardening de qualquer aplicação publicada atrás da Azion é impedir conexões diretas à infraestrutura de origem.

Quando um servidor mantém um endereço IP público acessível, um atacante pode tentar identificar esse endereço por meio de DNS histórico, reconhecimento de infraestrutura, certificados, vazamentos de configuração ou outras fontes de informação.

Mesmo que a aplicação esteja protegida pelo WAF, um acesso direto à origem pode contornar completamente as regras de segurança aplicadas na Edge.

Isso significa que uma aplicação pode ter WAF, Bot Manager e rate limiting corretamente configurados e continuar vulnerável a ataques que chegam diretamente ao servidor de origem.

O **Azion Origin Shield** permite restringir as conexões à origem aos endereços IP utilizados pela infraestrutura da Azion.

A implementação deve seguir estas práticas:

* Configurar o firewall da origem para aceitar conexões somente dos prefixos IPv4 e IPv6 publicados na Network List `Azion Origin Shield`.  
* Negar conexões provenientes de qualquer outra origem.  
* Aplicar a mesma restrição em Security Groups, Network ACLs, firewalls de rede e load balancers, conforme a arquitetura.  
* Remover regras antigas que permitam acesso público irrestrito.  
* Manter uma exceção administrativa controlada quando houver necessidade de acesso direto para operação e manutenção.  
* Monitorar tentativas de conexão recusadas na infraestrutura de origem.

**Mantenha a lista de IPs atualizada.** A lista `Azion Origin Shield` pode mudar conforme a infraestrutura da Azion evolui. A atualização da allowlist deve ser automatizada por meio da API ou CLI, com execução periódica e validação de todos os prefixos, incluindo IPv6.

Novos prefixos permanecem em espera por sete dias antes de começarem a se comunicar com as origens. Esse período permite atualizar a allowlist antes da entrada dos novos endereços em produção.

A atualização não deve depender exclusivamente de uma alteração manual após receber uma notificação por e-mail.

O fluxo recomendado é:

1. Consultar periodicamente a Network List `Azion Origin Shield`.  
2. Comparar os prefixos publicados com a allowlist da infraestrutura.  
3. Atualizar automaticamente as regras de acesso.  
4. Validar a aplicação da configuração.  
5. Registrar alterações e alertar em caso de divergência.

A restrição deve ser validada tentando acessar a origem diretamente, fora da infraestrutura da Azion. A conexão deve ser recusada.

**O que isso resolve:** impede que atacantes contornem o WAF, o Bot Manager e os demais controles aplicados na Edge por meio de conexões diretas ao backend.

## **2\. Utilize o WAF em modo Blocking em produção**

\<text\>**Prioridade: bloquear tentativas de exploração antes que alcancem a aplicação.**\</text\>

O Web Application Firewall (WAF) é um dos principais controles para proteger aplicações contra ataques que exploram vulnerabilidades em requisições HTTP.

Os orquestradores de pentest podem variar parâmetros, headers, métodos HTTP e payloads para testar diferentes possibilidades de exploração.

O WAF da Azion identifica ameaças por meio de oito famílias de ataque, incluindo SQL Injection, Cross-Site Scripting (XSS), Directory Traversal e Remote File Inclusion.

O WAF pode operar em dois modos:

| Modo | Comportamento |
| ----- | ----- |
| Logging | Identifica e registra ameaças, mas permite que a requisição continue até a aplicação |
| Blocking | Bloqueia requisições que atingem os limites de detecção configurados |

Uma configuração em Logging não representa proteção efetiva contra as ameaças identificadas. Ela serve para observar o tráfego, calibrar sensibilidades e identificar falsos positivos.

Por isso, a recomendação é utilizar Logging durante a fase inicial de calibração e migrar para Blocking em produção.

### **Processo recomendado de implantação**

**1\. Ative o WAF em Logging**

Associe um WAF Rule Set às regras do Firewall que protegem os caminhos da aplicação.

**2\. Observe o tráfego real**

Analise os eventos registrados e identifique quais requisições legítimas seriam classificadas como ameaças.

**3\. Ajuste a sensibilidade e as exceções**

Revise as famílias de ameaças e crie exceções específicas quando necessário. Evite exceções amplas que desabilitem a inspeção de partes significativas da aplicação.

**4\. Migre para Blocking**

Após a calibração, altere o comportamento Set WAF para Blocking.

Como referência operacional, considere a migração após pelo menos três dias de observação sem falsos positivos que afetem requisições legítimas. Esse período deve ser ampliado quando houver sazonalidade ou caminhos pouco utilizados.

**5\. Monitore continuamente**

Acompanhe os eventos bloqueados, alterações no perfil de tráfego e possíveis falsos positivos. Mudanças na aplicação podem exigir ajustes nas políticas.

### **Boas práticas para produção**

* Utilize Blocking como modo padrão de proteção em aplicações produtivas após a calibração.  
* Evite manter aplicações permanentemente em Logging por conveniência operacional.  
* Aplique WAF a todos os caminhos que recebem dados controlados pelo usuário.  
* Não deixe endpoints administrativos ou APIs fora da inspeção sem uma justificativa técnica.  
* Utilize sensibilidades adequadas ao perfil de cada aplicação.  
* Mantenha exceções específicas, documentadas e revisadas periodicamente.  
* Valide o comportamento do WAF em testes de regressão antes de alterações relevantes na aplicação.

Uma requisição bloqueada pelo WAF não deve alcançar o servidor de origem. Essa é uma das principais vantagens de executar a inspeção na infraestrutura distribuída da Azion.

**O que isso resolve:** reduz a possibilidade de exploração de vulnerabilidades conhecidas e impede que requisições identificadas como maliciosas cheguem à aplicação.

## **3\. Utilize Bot Manager para identificar e bloquear automação maliciosa**

\<text\>**Prioridade: identificar agentes automatizados antes que abusem das funcionalidades da aplicação.**\</text\>

Agentes de AI podem utilizar navegadores automatizados, alterar User-Agents, distribuir requisições entre diferentes endereços IP e reproduzir padrões de navegação semelhantes aos de usuários legítimos.

Por isso, identificar automação apenas pelo User-Agent ou pela reputação do endereço IP não é suficiente.

O Azion Bot Manager permite avaliar sinais associados ao comportamento das requisições e identificar diferentes tipos de automação.

Entre os cenários de maior risco estão:

* **Credential stuffing:** utilização automatizada de credenciais comprometidas para acessar contas.  
* **Brute force:** tentativas sistemáticas de descobrir senhas ou credenciais.  
* **Scraping:** extração automatizada de dados e conteúdos.  
* **Reconhecimento:** identificação sistemática de endpoints e recursos expostos.  
* **Abuso de funcionalidades:** utilização automatizada de operações legítimas para consumir recursos ou manipular processos.

O Bot Manager deve ser aplicado principalmente em endpoints que apresentam maior risco de abuso, como login, cadastro, recuperação de senha, busca, checkout e APIs públicas.

### **Boas práticas de configuração**

**1\. Ative a proteção nos endpoints críticos**

Não limite a aplicação do Bot Manager à página inicial. Identifique os caminhos que representam maior risco e configure as regras para avaliar as requisições correspondentes.

**2\. Utilize classificação comportamental**

Considere os sinais de automação identificados pelo Bot Manager. Não dependa exclusivamente de IP, User-Agent ou frequência de requisições.

**3\. Configure ações de bloqueio**

Identificar um bot não é suficiente. Configure as ações correspondentes aos limites de classificação para impedir que automações maliciosas continuem acessando os recursos protegidos.

**4\. Diferencie bots legítimos de maliciosos**

Crawlers autorizados, integrações e agentes legítimos precisam de políticas específicas. Evite bloquear indiscriminadamente todo tráfego automatizado.

**5\. Monitore os resultados**

Utilize os eventos do Bot Manager e o Real-Time Metrics para acompanhar a classificação das requisições e as ações executadas.

**6\. Revise as políticas continuamente**

Novas técnicas de automação e mudanças no comportamento dos usuários podem exigir ajustes nos critérios e nas ações aplicadas.

É importante entender que WAF e Bot Manager possuem responsabilidades diferentes. O WAF identifica padrões de exploração no conteúdo das requisições. O Bot Manager identifica comportamentos associados à automação.

Os dois controles devem trabalhar em conjunto, sob as regras do Firewall.

**O que isso resolve:** reduz o abuso automatizado das aplicações e dificulta operações de reconhecimento, scraping e ataques contra mecanismos de autenticação.

## **4\. Reduza a superfície de ataque e restrinja acessos**

Uma das consequências mais relevantes dos ataques coordenados por AI é a capacidade de transformar um acesso inicial em uma sequência de comprometimentos.

Uma credencial exposta, por exemplo, pode permitir que um atacante alcance APIs administrativas, ambientes de desenvolvimento e outros serviços internos.

A redução da superfície de ataque deve considerar tanto a exposição de serviços quanto o escopo das credenciais utilizadas.

Algumas medidas importantes incluem:

* Não expor diretamente serviços administrativos à Internet.  
* Restringir endpoints de gerenciamento a redes e identidades autorizadas.  
* Utilizar autenticação forte e MFA.  
* Aplicar controles de acesso por identidade e contexto.  
* Utilizar tokens com escopo mínimo necessário.  
* Estabelecer expiração e rotação de credenciais.  
* Evitar credenciais estáticas e compartilhadas em pipelines de CI/CD.  
* Separar permissões entre desenvolvimento, homologação e produção.

O Firewall da Azion pode aplicar restrições de tráfego e proteger os pontos de entrada das aplicações. Para controles de identidade e autorização, é necessário integrá-lo aos mecanismos de IAM e aos provedores de identidade da arquitetura.

Uma credencial comprometida não deve permitir acesso irrestrito a todos os recursos da organização.

**O que isso resolve:** reduz o impacto de credenciais expostas e dificulta a progressão de um ataque entre aplicações e ambientes.

## **5\. Valide requisições e aplique controles explícitos nas APIs**

APIs são uma superfície importante para orquestradores de pentest porque expõem operações e funcionalidades diretamente acessíveis por requisições HTTP.

Uma API pode aceitar requisições tecnicamente válidas, mas que não deveriam ser permitidas para determinado consumidor ou contexto.

Além de ataques tradicionais, é necessário considerar:

* Enumeração de endpoints e parâmetros.  
* Payloads incompatíveis com o contrato esperado.  
* Tentativas de acessar operações administrativas.  
* Abuso de operações legítimas.  
* Requisições com credenciais inválidas ou insuficientes.  
* Consumo excessivo de recursos por chamadas automatizadas.

O WAF da Azion atua na inspeção do tráfego HTTP, enquanto o Firewall permite organizar as regras de proteção e aplicar controles de acesso e rate limiting.

Para validação de contratos de API, a arquitetura também deve incluir validação OpenAPI no gateway ou na aplicação responsável pelo processamento.

Essa validação deve considerar métodos HTTP, parâmetros obrigatórios, tipos de campos, estrutura dos payloads, limites de tamanho e requisitos de autenticação e autorização.

Requisições que não atendam ao contrato devem ser rejeitadas antes de executar a lógica de negócio.

**O que isso resolve:** reduz a superfície de exploração das APIs e evita que requisições fora do contrato esperado alcancem os serviços de backend.

## **6\. Correlacione eventos e utilize inteligência de ameaças**

Ataques coordenados podem distribuir suas atividades entre diferentes endereços IP, redes e aplicações.

Analisar cada requisição isoladamente dificulta a identificação de uma operação coordenada.

O Real-Time Events da Azion fornece visibilidade sobre requisições e ações executadas pelos controles de segurança.

No processo de investigação, alguns campos são especialmente relevantes:

* Endereço IP de origem.  
* Domínio e aplicação acessados.  
* Path e método HTTP.  
* Status da resposta.  
* Identificador da requisição.  
* Regras executadas pelo Firewall.  
* Resultado da inspeção do WAF.  
* Informações de classificação do Bot Manager.  
* Eventos associados à execução de Functions.

A integração desses dados com sistemas de SIEM e fontes externas de Threat Intelligence permite enriquecer a investigação e atualizar políticas de segurança.

As Network Lists podem ser utilizadas para centralizar indicadores de rede e aplicar decisões de bloqueio ou permissão em diferentes regras e aplicações.

**O que isso resolve:** melhora a capacidade de identificar campanhas distribuídas, investigar ataques e atualizar controles de segurança com base nas evidências observadas.

## **Checklist de hardening para aplicações na Azion**

As seguintes práticas devem ser consideradas requisitos básicos para aplicações expostas à Internet.

| Controle | Boa prática | Prioridade |
| ----- | ----- | ----- |
| Origin Shield | Permitir na origem somente os prefixos IPv4 e IPv6 da Azion | Crítica |
| Origin Shield | Automatizar a atualização da allowlist | Crítica |
| Origin Shield | Testar e bloquear acesso direto ao IP da origem | Crítica |
| WAF | Ativar WAF Rule Set nos caminhos protegidos | Alta |
| WAF | Migrar para Blocking após calibração | Crítica |
| WAF | Evitar exceções amplas e permanentes | Alta |
| Bot Manager | Proteger endpoints críticos contra automação | Alta |
| Bot Manager | Configurar ações de bloqueio para bots maliciosos | Alta |
| Bot Manager | Monitorar classificações e falsos positivos | Alta |
| Firewall | Aplicar rate limiting nos endpoints sensíveis | Alta |
| Access Control | Restringir serviços administrativos | Alta |
| API Security | Validar contratos e autorização das operações | Alta |
| Observability | Monitorar eventos de segurança continuamente | Alta |

## **Uma arquitetura de defesa em profundidade**

Os controles apresentados devem funcionar de maneira integrada.

Uma arquitetura recomendada utiliza a infraestrutura distribuída da Azion para inspecionar e controlar o tráfego antes que ele alcance a origem.

O fluxo de proteção pode ser organizado da seguinte maneira:

1. **Edge Network:** recebe o tráfego e aplica a mitigação de ataques DDoS.  
2. **Firewall e Network Shield:** avaliam regras de acesso e origens conhecidas.  
3. **WAF em Blocking:** inspeciona e bloqueia requisições que apresentam padrões de exploração.  
4. **Bot Manager:** identifica e aplica ações contra automação maliciosa.  
5. **Rate limiting e Functions:** aplicam controles adicionais de acordo com o comportamento da aplicação.  
6. **Origin Shield:** restringe as conexões à origem aos endereços autorizados da Azion.  
7. **Real-Time Events:** fornece visibilidade para monitoramento e investigação.

É importante observar que o Origin Shield atua na conexão entre a infraestrutura da Azion e a origem. Sua configuração deve ser complementada pelas regras de acesso no firewall do backend. Os controles de WAF e Bot Manager atuam no processamento das requisições na Edge.

Essa separação permite proteger tanto o caminho de entrada quanto a infraestrutura que recebe as requisições.

## **Conclusão**

Os orquestradores de pentest baseados em AI estão mudando a velocidade e a escala da exploração de vulnerabilidades. O reconhecimento, a enumeração e a validação de caminhos de ataque podem ser executados por múltiplos agentes em paralelo, com adaptação contínua conforme os resultados encontrados.

Nesse cenário, proteger aplicações apenas com assinaturas conhecidas de WAF não é suficiente.

Três práticas devem ser tratadas como fundamentais:

* **Origin Shield:** impedir que atacantes contornem a Edge e alcancem diretamente os servidores de origem.  
* **WAF em Blocking:** garantir que as ameaças identificadas sejam efetivamente bloqueadas antes de alcançar a aplicação.  
* **Bot Manager:** identificar e bloquear automações maliciosas que exploram funcionalidades legítimas das aplicações.

Esses controles devem ser complementados por rate limiting, políticas de acesso, validação de APIs e observabilidade contínua.

A plataforma Azion permite implementar essa estratégia em uma infraestrutura distribuída, com políticas aplicadas na Edge e proteção antes que as requisições alcancem os serviços de origem.

**A defesa contra ataques coordenados por AI começa com uma arquitetura que não permita contornar seus controles de segurança, bloqueie ameaças identificadas e diferencie usuários legítimos de automações maliciosas.**

