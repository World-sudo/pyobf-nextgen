from . import project as _project

globals().update(
    {
        name: value
        for name, value in vars(_project).items()
        if not name.startswith('__')
    }
)
