// Applies the saved theme and colour before the first paint (the page's script policy allows only files).
try {
  var t = localStorage.getItem('simple-vault-theme')
  var d = t === 'dark' || (t !== 'light' && matchMedia('(prefers-color-scheme: dark)').matches)
  document.documentElement.classList.toggle('dark', d)
  var c = { emerald: '#0b8159', teal: '#0e7e7a', blue: '#206be3', indigo: '#6761da', violet: '#8456d5', rose: '#d52954', amber: '#ad5b09', slate: '#60728a' }[localStorage.getItem('simple-vault-accent')]
  if (c) document.documentElement.style.setProperty('--accent', c)
} catch (e) {}
