"""Self-contained ordinary sites; no remote assets, service secrets or scripts."""
import hashlib
import html
import json

STYLES = {
    'journal': ('#f4efe5', '#282c26', '#55734e', 'Georgia,serif', '1fr'),
    'gallery': ('#151a24', '#e9edf4', '#91b7e5', 'Arial,sans-serif', 'repeat(auto-fit,minmax(240px,1fr))'),
    'notes': ('#f1f5f8', '#16324a', '#217a83', 'Verdana,sans-serif', 'repeat(auto-fit,minmax(300px,1fr))'),
}


def validate(value):
    if not isinstance(value, dict) or set(value) != {'title', 'description', 'style', 'articles'}:
        raise ValueError('У сайта нужны название, описание, оформление и материалы')
    if value['style'] not in STYLES:
        raise ValueError('Неизвестное оформление сайта')
    for key, limit in [('title', 120), ('description', 600)]:
        if not isinstance(value[key], str) or not value[key].strip() or len(value[key]) > limit:
            raise ValueError('Некорректный текст сайта')
    if not isinstance(value['articles'], list) or not 1 <= len(value['articles']) <= 24:
        raise ValueError('Нужно от 1 до 24 материалов сайта')
    for article in value['articles']:
        if not isinstance(article, dict) or set(article) != {'title', 'text'}:
            raise ValueError('Некорректный материал сайта')
        for key, limit in [('title', 160), ('text', 12000)]:
            if not isinstance(article[key], str) or not article[key].strip() or len(article[key]) > limit:
                raise ValueError('Пустой или слишком длинный материал')
    return value


def check_distinct(sites):
    """Fleet preflight: colour/title changes alone do not make a different site."""
    seen = set()
    for value in sites:
        validate(value)
        body = [' '.join(a['text'].split()).casefold() for a in value['articles']]
        digest = hashlib.sha256(json.dumps(sorted(body), ensure_ascii=False).encode()).hexdigest()
        if digest in seen:
            raise ValueError('На нодах повторяется содержимое сайта; нужны разные материалы')
        seen.add(digest)


def render(value):
    validate(value)
    bg, fg, accent, font, columns = STYLES[value['style']]
    esc = html.escape
    articles = ''.join('<article><h2>' + esc(a['title']) + '</h2><p>' +
                       esc(a['text']).replace('\n', '<br>') + '</p></article>' for a in value['articles'])
    return ('<!doctype html><html lang="ru"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>' + esc(value['title']) + '</title><style>'
            '*{box-sizing:border-box}body{margin:0;background:' + bg + ';color:' + fg + ';font-family:' + font + '}'
            'main{max-width:1080px;margin:auto;padding:clamp(20px,5vw,64px)}'
            'header{padding:20px 0 36px;border-bottom:2px solid ' + accent + '}'
            'h1{font-size:clamp(30px,5vw,54px);line-height:1.12;overflow-wrap:anywhere}'
            'h2{font-size:23px}p{line-height:1.75;overflow-wrap:anywhere}'
            'section{display:grid;grid-template-columns:' + columns + ';gap:28px;padding-top:24px}'
            'article{min-width:0;padding:16px 0}header p{max-width:720px}'
            '@media(max-width:600px){section{grid-template-columns:1fr}}'
            '</style><main><header><h1>' + esc(value['title']) + '</h1><p>' + esc(value['description']) +
            '</p></header><section>' + articles + '</section></main></html>').encode()
