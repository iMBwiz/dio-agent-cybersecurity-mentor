# DIO Agent — Cybersecurity Mentor



## Sobre o projeto

Desenvolvi este projeto durante um desafio de cibersegurança da DIO. A proposta foi transformar o [DIO Agent](https://github.com/digitalinnovationone/dio-agent) em um mentor de segurança, capaz de orientar estudantes na análise de vulnerabilidades e na investigação de possíveis incidentes.

Durante as aulas, pratiquei a identificação e correção de SQL Injection em Python e aprendi a personalizar um agente de IA utilizando arquivos Markdown, sem precisar treinar um modelo. Como melhoria própria, acrescentei uma segunda Skill voltada à resposta a incidentes.

**Ferramentas utilizadas:** Hermes, VS Code, Python, SQLite e Markdown.



## 1\. Análise de vulnerabilidade em Python

Criei um arquivo `app.py` com um sistema simples de login propositalmente vulnerável. A consulta SQL recebia diretamente os dados digitados pelo usuário.

```python
import sqlite3


def fazer\_login(usuario, senha):
    conexao = sqlite3.connect('banco\_de\_dados.db')
    cursor = conexao.cursor()

    query = f"SELECT \* FROM usuarios WHERE username = '{usuario}' AND password = '{senha} '"

    cursor.execute(query)
    resultado = cursor.fetchone()
    conexao.close()

    if resultado:
        return "Acesso Permitido!"
    else:
        return "Acesso Negado."
```

Pedi ao agente que analisasse o código utilizando o seguinte prompt:

```text
Atue como um Especialista em AppSec. Leia o arquivo app.py nesta pasta.
Identifique se existe alguma vulnerabilidade crítica, explique como um
atacante poderia explorá-la, cite a técnica correspondente no MITRE ATT\&CK
reescreva o código corrigindo a falha de forma segura
```

O agente identificou uma vulnerabilidade de SQL Injection (CWE-89) e apresentou uma versão corrigida. Não registrei a técnica específica do MITRE ATT\&CK retornada.

### Código corrigido pelo agente

```python
import hashlib
import hmac
import secrets
import sqlite3
from contextlib import closing


ITERACOES\_PBKDF2 = 600\_000


def criar\_hash\_senha(senha: str) -> str:
    """Gera hash PBKDF2-SHA256 para armazenar no campo usuarios.password."""
    if not isinstance(senha, str) or not senha:
        raise ValueError("A senha deve ser uma string não vazia.")

    sal = secrets.token\_bytes(16)
    digest = hashlib.pbkdf2\_hmac(
        "sha256", senha.encode("utf-8"), sal, ITERACOES\_PBKDF2
    )
    return f"pbkdf2\_sha256${ITERACOES\_PBKDF2}${sal.hex()}${digest.hex()}"


def verificar\_hash\_senha(senha: str, senha\_armazenada: str) -> bool:
    """Valida somente hashes PBKDF2 no formato emitido por criar\_hash\_senha."""
    if not isinstance(senha, str) or not isinstance(senha\_armazenada, str):
        return False

    try:
        algoritmo, iteracoes\_texto, sal\_hex, digest\_esperado\_hex = senha\_armazenada.split("$")
        iteracoes = int(iteracoes\_texto)
        sal = bytes.fromhex(sal\_hex)
        digest\_esperado = bytes.fromhex(digest\_esperado\_hex)
    except (ValueError, TypeError):
        return False

    # Limites impedem custo excessivo controlado por dados corrompidos no banco.
    if (
        algoritmo != "pbkdf2\_sha256"
        or not 100\_000 <= iteracoes <= 2\_000\_000
        or len(sal) != 16
        or len(digest\_esperado) != hashlib.sha256().digest\_size
    ):
        return False

    digest\_calculado = hashlib.pbkdf2\_hmac(
        "sha256", senha.encode("utf-8"), sal, iteracoes
    )
    return hmac.compare\_digest(digest\_calculado, digest\_esperado)


# Hash fictício para que usuário inexistente também exija uma verificação PBKDF2.
\_HASH\_DUMMY = criar\_hash\_senha(secrets.token\_urlsafe(32))


def fazer\_login(usuario: str, senha: str) -> str:
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "Acesso Negado."

    try:
        with closing(sqlite3.connect("banco\_de\_dados.db", timeout=5)) as conexao:
            cursor = conexao.cursor()
            cursor.execute(
                "SELECT password FROM usuarios WHERE username = ?",
                (usuario,),
            )
            resultado = cursor.fetchone()
    except sqlite3.Error:
        # Erros internos do banco não devem revelar detalhes ao usuário.
        return "Acesso Negado."

    hash\_armazenado = resultado\[0] if resultado else \_HASH\_DUMMY
    senha\_valida = verificar\_hash\_senha(senha, hash\_armazenado)

    if resultado and senha\_valida:
        return "Acesso Permitido!"
    return "Acesso Negado."
```

O resultado foi diferente do exemplo apresentado na aula. Além de separar os dados do usuário da consulta SQL, o agente utilizou PBKDF2 e um salt aleatório para proteger as senhas armazenadas.

Após solicitar uma nova análise, o agente informou que os testes de login válido, senha incorreta, usuário inexistente e tentativa de SQL Injection passaram. Esses resultados foram reportados pela IA, sem validação independente. A correção exige que as senhas no banco estejam no formato de hash esperado e não garante a segurança de toda a aplicação.

<!-- Adicionar print da análise e da validação do app.py. -->



## 2\. Skill: Vulnerability Analysis

Seguindo a proposta da aula, criei uma habilidade para orientar estudantes na identificação de vulnerabilidades, avaliação de riscos e boas práticas de segurança.

O roteiro ensina o agente a entender o cenário, explicar a vulnerabilidade, avaliar impacto, probabilidade e severidade e sugerir medidas defensivas.

Também criei uma base de conhecimento com conceitos como vulnerabilidade, ameaça, risco, confidencialidade, integridade e disponibilidade.

**Teste:** apresentei um cenário de um servidor Ubuntu de laboratório exposto à internet. O agente sugeriu verificações de portas, firewall, atualizações e configuração do SSH. Alguns dos comandos sugeridos foram:

```bash
sudo ss -tulpn
sudo ufw status verbose
cat /etc/os-release
apt list --upgradable
```

No primeiro retorno, ele sugeriu comandos antes de entender completamente o cenário. Após fornecer mais contexto, recebi uma orientação mais organizada, com explicações sobre o objetivo de cada verificação.

<!-- Adicionar print do teste de análise de vulnerabilidades. -->

## 3\. Minha contribuição: Incident Response

Para ir além da proposta da aula, criei a Skill `incident-response`, voltada à investigação de possíveis incidentes de segurança.

Como ainda estou começando na área e não tenho conhecimento aprofundado sobre resposta a incidentes, utilizei o ChatGPT para me ajudar a entender os conceitos e estruturar os arquivos dessa nova habilidade. Depois, implementei e testei as instruções no Hermes.

A nova Skill orienta o agente a:

* Investigar atividades suspeitas sem tirar conclusões precipitadas.
* Diferenciar fatos de hipóteses e avaliar possíveis impactos.
* Preservar logs e outras evidências.
* Orientar medidas de contenção, erradicação e recuperação.

### Testando a nova habilidade

Apresentei um cenário fictício de um servidor Ubuntu que registrou várias tentativas de login malsucedidas durante a madrugada, além de um login bem-sucedido de um IP desconhecido.

O agente considerou que o acesso poderia ser legítimo, por exemplo, por meio de uma VPN. Também sugeriu consultar os registros de autenticação e alertou sobre a importância de não apagar logs ou reiniciar o servidor precipitadamente.

No primeiro teste, ele ainda apresentou comandos antes de coletar todo o contexto. Por isso, enviei um segundo prompt pedindo que organizasse a investigação e explicasse seu raciocínio antes de agir.

|Ponto analisado|Segundo retorno do agente|
|-|-|
|Situação|Evento suspeito, sem invasão confirmada|
|Hipóteses|Acesso legítimo, tentativas automatizadas ou acesso indevido|
|Impacto|Possível exposição ou alteração de dados e serviços|
|Severidade|Indeterminada por falta de evidências|
|Prioridade|Alta prioridade de investigação|

Um dos pontos mais interessantes foi aprender que uma atividade suspeita pode exigir investigação urgente sem necessariamente representar uma invasão confirmada.

<!-- Adicionar prints dos dois testes de resposta a incidentes. -->

Os testes das Skills foram conversas sobre cenários simulados, sem executar comandos em servidores reais. A melhora no segundo retorno ocorreu após fornecer um prompt mais detalhado; as respostas, por si só, não comprovam que todos os arquivos personalizados foram carregados.

## 4\. Arquivos do projeto

```text
dio-agent-main/
├── agent/
│   ├── app.py
│   ├── persona.md
│   └── knowledge/
│       ├── security-basics.md
│       └── incident-response-basics.md
├── skills/
│   ├── vulnerability-analysis/
│   │   ├── README.md
│   │   └── SKILL.md
│   └── incident-response/
│       ├── README.md
│       └── SKILL.md
├── AGENTS.md
└── README.md
```

* [Vulnerability Analysis](skills/vulnerability-analysis/SKILL.md): instruções de análise de vulnerabilidades.
* [Incident Response](skills/incident-response/SKILL.md): instruções de investigação de incidentes.
* `agent/knowledge/`: arquivos de referência com conceitos de segurança.
* `agent/persona.md`: postura do agente como mentor.
* `AGENTS.md`: orientações sobre quando utilizar cada habilidade.



## O que aprendi

Com este desafio, tive meu primeiro contato com a personalização de agentes de IA. Aprendi mais sobre SQL Injection, proteção de senhas, análise de riscos e os primeiros passos de uma investigação de segurança.

Também percebi a importância de testar as respostas da IA, questionar suas recomendações e fornecer contexto antes de tomar decisões.

Projeto educacional desenvolvido durante meus estudos na DIO.

