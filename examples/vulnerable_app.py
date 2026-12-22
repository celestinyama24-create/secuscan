# Exemple d'application volontairement vulnérable, pour la démonstration.
# NE PAS utiliser ce fichier en production.
import pickle

import requests
import yaml
from django.utils.safestring import mark_safe

SECRET_KEY = "django-insecure-cle-codee-en-dur-1234"
DATABASE_PASSWORD = "admin123"


def recherche(cursor, nom):
    # Injection SQL par concaténation
    cursor.execute("SELECT * FROM clients WHERE nom = '" + nom + "'")


def import_yaml(flux):
    return yaml.load(flux)


def deserialiser(donnees):
    return pickle.loads(donnees)


def appel_externe(url):
    return requests.get(url, verify=False)


def rendu_brut(html):
    return mark_safe(html)
