
BS = chr(92)
p = '/workspace/Quantum-Bound-Attestation/source/chapters/ch14.tex'
t = open(p, encoding='utf-8').read()
old = ('Third, the first ten bits of the ciphertext hold\n'
       'the compressed value of $u[0]$, and the adversary is free to set them to anything, because')
new = ('Third, the first $d_u$ bits of the ciphertext hold\n'
       'the compressed value of $u[0]$, ten of them for ML-KEM-768, and the adversary is free to\n'
       'set them to anything, because')
assert old in t, 'pattern not found'
t = t.replace(old, new)
old2 = ('An adversary holding a decryption oracle now scans those ten bits. For each candidate')
new2 = ('An adversary holding a decryption oracle now scans that block. For each candidate')
assert old2 in t
t = t.replace(old2, new2)
open(p, 'w', encoding='utf-8').write(t)
print('ch14 refined')
i = t.find('Third, the first')
print(t[i:i+420])
