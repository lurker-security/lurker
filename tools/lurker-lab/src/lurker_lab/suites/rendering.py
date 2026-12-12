"""Render the frozen offline report asset with strict, escaped plain values."""

from importlib.resources import files
from pathlib import Path

from lurker_lab.common.assets import source_path


def report_asset(filename):
    name = "_assets/" + filename
    resource = files("lurker_lab").joinpath(name)
    if resource.is_file():
        return resource.read_bytes()
    return source_path(Path(__file__).resolve().parents[1], name).read_bytes()


def report_template():
    return report_asset("report.html.j2")


def plain_values(value):
    if value is None or type(value) in (str, int, bool):
        return
    if type(value) in (list, tuple):
        for item in value:
            plain_values(item)
        return
    if type(value) is dict and all(type(key) is str for key in value):
        for item in value.values():
            plain_values(item)
        return
    raise ValueError("report context requires plain values without trusted HTML or executable objects")


def render(template_bytes, context, view):
    if view not in ("summary", "detail"):
        raise ValueError("unknown report view")
    plain_values(context)
    # Native workers need no template dependency. Rendering runs after collection.
    from jinja2 import Environment, StrictUndefined
    environment = Environment(autoescape=True, undefined=StrictUndefined,
                              newline_sequence="\n", keep_trailing_newline=True)
    template = environment.from_string(template_bytes.decode("utf-8", errors="strict"))
    return template.render(**dict(context, view=view)).encode("utf-8")


def render_views(template_bytes, context):
    return {"index.html": render(template_bytes, context, "summary"),
            "detail.html": render(template_bytes, context, "detail")}
