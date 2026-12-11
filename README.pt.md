# SEAL-OT

**O seu contador de energia pode mentir. Daria por isso?**

[English](README.md) · Português

O SEAL-OT é um *cyber range* de código aberto para a telemetria de energia. Simula um
pequeno centro de dados com produção solar (contador da rede, inversor solar, controlador
do servidor e régua de tomadas), com os aparelhos a falar os protocolos reais. Ataca esses
dados de onze maneiras e mede, contra valores reais conhecidos, o que cada defesa deteta,
contém, recupera e deixa passar. Os resultados estão associados às medidas do artigo
21.º, n.º 2, da diretiva NIS2.

```sh
git clone https://github.com/nelsonvicente-art/seal-ot && cd seal-ot
sh deploy/compose/run-scenarios.sh        # Docker; resultados e relatório HTML em ./results
```

## O que mostra

<img src="docs/assets/results.png" width="600" alt="Pontuação por ataque: telemetria convencional contra telemetria assinada e cruzada">

Cinco corridas independentes em máquinas limpas ([docs/results.md](docs/results.md)):

- **Telemetria convencional:** média de **6 em 100**, e nenhum ataque é detetado.
- **Telemetria assinada e cruzada:** média de **87 em 100**. Um aparelho que mente na origem
  é apanhado em cerca de 10 segundos, e o relatório assinado marca esse período como
  *em disputa*, em vez de o esconder.
- **Zero falsos alarmes** em horas de funcionamento normal.
- **Um ataque não é apanhado, de propósito:** dois aparelhos que mentem em conjunto, para
  que os contadores continuem a bater certo. Um teste que só mostra vitórias não é um teste.

## Porquê o SEAL-OT

| | Avaliação de preparação habitual | SEAL-OT |
|---|---|---|
| Evidência | Questionários, entrevistas, documentos | Ataques reais à cadeia de telemetria |
| Resultado | Um juízo num momento | Números medidos contra a verdade, por cenário e por medida NIS2 |
| Repetível | Difícil de repetir da mesma forma | Os mesmos cenários e a mesma seed, depois de cada alteração |
| Verificável por terceiros | Confiar no relatório do avaliador | Código aberto, relatórios assinados e evidência verificável sem ligação |
| Limites | Raramente ditos | Escritos em cada relatório |

## Documentação

A documentação técnica está em inglês:

- [Arquitetura, cenários, métricas e como correr](README.md)
- [Resultados medidos](docs/results.md)
- [Associação à NIS2](docs/nis2-mapping.md)
- [Escrever cenários](docs/writing-scenarios.md)
- [Como contribuir](CONTRIBUTING.md) e [política de segurança](SECURITY.md)

## Serviços profissionais

O SEAL-OT é criado e mantido pela [Serial Alice](https://serialalice.pt). Se gere um centro
de dados ou uma instalação de energia e precisa de uma avaliação de preparação NIS2 da sua
própria telemetria, com evidência em vez de questionários, fazemo-la por si.

A Serial Alice também certifica a energia gasta por cargas de trabalho de IA, medida dentro
da GPU e assinada. Em conjunto, os dois leem a mesma energia nas duas pontas: o SEAL-OT nos
contadores da instalação, a Serial Alice na GPU, e cada um verifica o outro.

## Licença

Apache License 2.0. Ver [LICENSE](LICENSE) e [NOTICE](NOTICE).
