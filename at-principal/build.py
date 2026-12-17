#!/usr/bin/env python3
"""Expande <<code:lang:arq>>, <<out:arq[:a-b]>>, <<md:arq>> -> HTML (pandoc) -> PDF (WeasyPrint)
e insere a capa (CAPA.docx convertida) como primeira pagina."""
import re
import subprocess
from pathlib import Path

from pypdf import PdfReader, PdfWriter
from weasyprint import HTML

BASE = Path(__file__).parent
MAXL = 160
SAIDA = BASE / "JoaoVictor_Martins_DR4_AT.PDF"


def ler(arq, faixa=None):
    linhas = (BASE / arq).read_text(errors="replace").splitlines()
    if faixa:
        a, b = map(int, faixa.split("-"))
        linhas = linhas[a - 1:b]
    return linhas


REPO = "https://github.com/joaovqmartins/network-diagnostics-python/blob/main/at-principal"


def faixas(arq, spec):
    """spec: lista separada por virgula de nomes de funcao (via ast) ou faixas a-b."""
    import ast
    arvore = ast.parse((BASE / arq).read_text()) if arq.endswith(".py") else None
    res = []
    for item in spec.split(","):
        if re.fullmatch(r"\d+-\d+", item):
            res.append(tuple(map(int, item.split("-"))))
            continue
        no = next(n for n in ast.walk(arvore)
                  if isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name == item)
        ini = min([no.lineno] + [d.lineno for d in no.decorator_list])
        res.append((ini, no.end_lineno))
    return sorted(res)


def trecho(lang, arq, spec):
    todas = (BASE / arq).read_text(errors="replace").splitlines()
    blocos, rotulos = [], []
    for a, b in faixas(arq, spec):
        blocos.append("\n".join(todas[a - 1:b]))
        rotulos.append(f"{a}–{b}")
    corpo = "\n\n# [...]\n\n".join(blocos) if lang == "python" else "\n\n# [...]\n\n".join(blocos)
    return (f"\n::: {{.legenda .codigo}}\nTrecho — `{arq}` (linhas {', '.join(rotulos)} de {len(todas)}) · "
            f"[arquivo completo no repositório]({REPO}/{arq})\n:::\n\n"
            f"```{lang}\n{corpo}\n```\n")


def expandir(m):
    tipo, resto = m.group(1), m.group(2)
    if tipo == "link":
        return (f"\n::: {{.legenda .codigo}}\nScript — `{resto}` · os comandos executados "
                f"aparecem na evidência abaixo · [ver no repositório]({REPO}/{resto})\n:::\n")
    if tipo == "trecho":
        lang, arq, spec = resto.split(":", 2)
        return trecho(lang, arq, spec)
    if tipo == "code":
        lang, arq = resto.split(":", 1)
        return (f"\n::: {{.legenda .codigo}}\nCódigo — `{arq}`\n:::\n\n"
                f"```{lang}\n" + "\n".join(ler(arq)) + "\n```\n")
    if tipo == "md":
        return "\n" + "\n".join(ler(resto)[1:]) + "\n"
    partes = resto.split(":")
    arq, faixa = partes[0], (partes[1] if len(partes) > 1 else None)
    linhas = ler(arq, faixa)
    if len(linhas) > MAXL:
        linhas = linhas[:MAXL] + [f"... [{len(linhas) - MAXL} linhas omitidas; arquivo completo em {arq}]"]
    rot = arq + (f" (linhas {faixa})" if faixa else "")
    return (f"\n::: {{.legenda .evid}}\nEvidência — `{rot}`\n:::\n\n"
            "```text\n" + "\n".join(linhas) + "\n```\n")


md = (BASE / "relatorio.md").read_text()
md = re.sub(r"<<(code|out|md|trecho|link):([^>]+)>>", expandir, md)
md = md.replace("\\newpage\n", "")
# a primeira secao (Ambiente) comeca em pagina nova, apos o sumario; demais secoes fluem
md = md.replace("# Ambiente de execução", "# Ambiente de execução {.inicio}", 1)
(BASE / "build").mkdir(exist_ok=True)
(BASE / "build/relatorio_expandido.md").write_text(md)
subprocess.run(["pandoc", "build/relatorio_expandido.md", "-s", "--toc", "--toc-depth=2",
                "--highlight-style=tango", "-M", "lang=pt-BR", "-c", "../estilo.css",
                "-o", "build/relatorio.html"], cwd=BASE, check=True)
HTML(filename=str(BASE / "build/relatorio.html")).write_pdf(BASE / "build/corpo.pdf")

w = PdfWriter()
if (BASE / "CAPA.docx").exists():  # capa opcional (nao versionada)
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf", "--outdir", "build", "CAPA.docx"],
                   cwd=BASE, check=True, capture_output=True)
    w.append(str(BASE / "build/CAPA.pdf"))
w.append(str(BASE / "build/corpo.pdf"))
w.add_metadata({"/Title": "Programação Distribuída com Redes usando Linux e Python - AT DR4",
                "/Author": "João Victor Martins Pinheiro"})
w.write(SAIDA)
print("paginas:", len(PdfReader(SAIDA).pages))
