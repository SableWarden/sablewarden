"""An ordinary visitor of the shop: opens pages, searches, pauses. Counts the answers."""
import collections, random, ssl, time, urllib.error, urllib.request

context = ssl._create_unverified_context()  # the lab makes its own certificate
pages = ["/", "/rest/products/search?q=", "/rest/products/search?q=apple", "/api/Quantitys/", "/rest/languages", "/assets/public/images/JuiceShop_Logo.png"]
headers = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
    "Accept": "text/html,application/json,*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Site": "same-origin",
}
seen = collections.Counter()
while True:
    try:
        answer = urllib.request.urlopen(urllib.request.Request("https://shop.lab" + random.choice(pages), headers=headers), timeout=20, context=context)
        seen[answer.status] += 1
    except urllib.error.HTTPError as e:
        seen[e.code] += 1
    except Exception as e:
        seen[type(e).__name__] += 1
    print("guest", dict(seen))
    time.sleep(random.uniform(2, 10))
