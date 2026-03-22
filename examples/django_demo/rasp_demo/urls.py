from django.urls import path

from . import views

urlpatterns = [
    path("", views.index, name="index"),
    path("health", views.health, name="health"),
    path("demo/cmd", views.demo_cmd, name="demo_cmd"),
    path("demo/subprocess", views.demo_subprocess, name="demo_subprocess"),
    path("demo/file-read", views.demo_file_read, name="demo_file_read"),
    path("demo/file-write", views.demo_file_write, name="demo_file_write"),
    path("demo/network", views.demo_network, name="demo_network"),
    path("demo/sql", views.demo_sql, name="demo_sql"),
    path("demo/pickle", views.demo_pickle, name="demo_pickle"),
    path("demo/marshal", views.demo_marshal, name="demo_marshal"),
    path("demo/eval", views.demo_eval, name="demo_eval"),
    path("demo/archive", views.demo_archive, name="demo_archive"),
    path("demo/pathlib", views.demo_pathlib, name="demo_pathlib"),
]
