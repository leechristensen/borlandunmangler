namespace Pass13Scope {
int scoped_data = 7;
int scoped_function(int value) { return scoped_data + value; }
}

int pass13_use_scope() {
    return Pass13Scope::scoped_function(Pass13Scope::scoped_data);
}
