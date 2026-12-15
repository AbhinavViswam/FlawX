from django import forms
from flask import Flask, request

app = Flask(__name__)


@app.route("/users", methods=["POST"])
def create_user(User, db):
    # ruleid: fx-py-044-mass-assignment
    user = User(**request.json)
    db.session.add(user)


def django_view(request, Profile):
    # ruleid: fx-py-044-mass-assignment
    Profile.objects.create(**request.POST.dict())


@app.route("/me", methods=["PATCH"])
def update_me(user):
    for key, value in request.get_json().items():
        # ruleid: fx-py-044-mass-assignment
        setattr(user, key, value)


class ProfileForm(forms.ModelForm):
    class Meta:
        model = object
        # ruleid: fx-py-044-mass-assignment
        fields = "__all__"


class SafeForm(forms.ModelForm):
    class Meta:
        model = object
        # ok: fx-py-044-mass-assignment
        fields = ["display_name", "bio"]


@app.route("/ok", methods=["POST"])
def ok(User):
    data = request.get_json()
    # ok: fx-py-044-mass-assignment
    return User(name=data["name"], email=data["email"])
