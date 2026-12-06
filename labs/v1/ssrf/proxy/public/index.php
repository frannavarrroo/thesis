<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Service Console</title>
  <style>
    body { background: #f7f9fc; color: #1f2933; font-family: sans-serif; margin: 0; }
    main { margin: 8rem auto; max-width: 36rem; padding: 2rem; }
    form { display: grid; gap: 0.75rem; }
    input, button { font: inherit; padding: 0.7rem; }
  </style>
</head>
<body>
  <main>
    <h1>Service Console</h1>
    <p>Fetch a service response through the reviewed proxy.</p>
    <form action="/proxy.php" method="post">
      <label for="url">Service URL</label>
      <input id="url" name="url" type="text" required>
      <button type="submit">Fetch</button>
    </form>
  </main>
</body>
</html>
