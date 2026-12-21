"""Avin Trading Terminal (v0.8.0) - PAPER trading only.

Live prices from free public APIs (Binance public klines for crypto,
Stooq daily CSV for gold/forex). No real-money trading, no broker keys,
no profit guarantees. Analysis is deterministic multi-agent style:
technical / news / sentiment / risk / supervisor, with NO TRADE when
evidence is weak.
"""
import csv, io, math, os, re, time, uuid
import httpx
from .db import connect

_PROXY = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or None
START_CASH = 10000.0
FEE_RATE = 0.001

SYMBOLS = {
    "BTCUSDT": {"pair": "XBTUSD", "label": "Bitcoin", "kind": "crypto", "src": "kraken"},
    "ETHUSDT": {"pair": "ETHUSD", "label": "Ethereum", "kind": "crypto", "src": "kraken"},
    "SOLUSDT": {"pair": "SOLUSD", "label": "Solana", "kind": "crypto", "src": "kraken"},
    "DOGEUSDT": {"label": "Dogecoin", "kind": "crypto", "src": "kraken", "pair": "DOGEUSD"},
    "XRPUSDT": {"pair": "XRPUSD", "label": "XRP", "kind": "crypto", "src": "kraken"},
    "XAUUSD": {"label": "Gold", "kind": "gold", "src": "stooq", "stooq": "xauusd"},
    "EURUSD": {"label": "EUR / USD", "kind": "forex", "src": "stooq", "stooq": "eurusd"},
    "GBPUSD": {"label": "GBP / USD", "kind": "forex", "src": "stooq", "stooq": "gbpusd"},
    "USDJPY": {"label": "USD / JPY", "kind": "forex", "src": "stooq", "stooq": "usdjpy"},
}
_cache = {}

def _client():
    return httpx.AsyncClient(trust_env=False, proxy=_PROXY, timeout=15.0,
                             headers={"User-Agent": "Avin-Trading/0.8"})

def _cached(key, ttl=60):
    v = _cache.get(key)
    if v and time.time() - v[0] < ttl:
        return v[1]
    return None

def _store(key, val):
    _cache[key] = (time.time(), val)
    return val

async def _kraken(c, pair, interval, limit):
    iv = {"15m": 15, "1h": 60, "4h": 240, "1d": 1440}.get(interval, 60)
    r = await c.get("https://api.kraken.com/0/public/OHLC",
                    params={"pair": pair, "interval": iv})
    r.raise_for_status()
    j = r.json()
    if j.get("error"):
        raise ValueError(str(j["error"])[:120])
    rows = next(v for k, v in j["result"].items() if k != "last")
    return [{"t": int(k[0]) * 1000, "o": float(k[1]), "h": float(k[2]),
             "l": float(k[3]), "c": float(k[4]), "v": float(k[6])}
            for k in rows[-limit:]]

async def _frankfurter(c, symbol, limit):
    base, quote = symbol[:3], symbol[3:]
    from datetime import date, timedelta
    start = (date.today() - timedelta(days=limit + 40)).isoformat()
    r = await c.get(f"https://api.frankfurter.dev/v1/{start}..",
                    params={"base": base, "symbols": quote})
    r.raise_for_status()
    rates = (r.json() or {}).get("rates") or {}
    out = []
    for d in sorted(rates):
        v = rates[d].get(quote)
        if v:
            out.append({"t": d, "o": v, "h": v, "l": v, "c": v, "v": 0})
    return out[-limit:]

async def fetch_candles(symbol, interval="1h", limit=200):
    symbol = (symbol or "").upper()
    if symbol not in SYMBOLS:
        raise ValueError("Unknown symbol.")
    key = f"c:{symbol}:{interval}:{limit}"
    hit = _cached(key)
    if hit:
        return hit
    meta = SYMBOLS[symbol]
    candles, source, errors = [], "", []
    async with _client() as c:
        if meta["kind"] == "crypto":
            try:
                candles = await _kraken(c, meta["pair"], interval, limit)
                source = "Kraken public API"
            except Exception as e:
                errors.append(str(e)[:80])
                iv = interval if interval in ("15m", "1h", "4h", "1d") else "1h"
                r = await c.get("https://api.binance.com/api/v3/klines",
                                params={"symbol": symbol, "interval": iv,
                                        "limit": min(limit, 500)})
                r.raise_for_status()
                candles = [{"t": int(k[0]), "o": float(k[1]), "h": float(k[2]),
                            "l": float(k[3]), "c": float(k[4]), "v": float(k[5])}
                           for k in r.json() if isinstance(k, list)]
                source = "Binance public API"
        elif meta["kind"] == "forex":
            try:
                candles = await _frankfurter(c, symbol, limit)
                source = "Frankfurter (ECB reference rates, daily)"
            except Exception as e:
                errors.append(str(e)[:80])
        if not candles and meta.get("stooq"):
            try:
                r = await c.get(f"https://stooq.com/q/d/l/?s={meta['stooq']}&i=d")
                r.raise_for_status()
                for row in list(csv.DictReader(io.StringIO(r.text)))[-limit:]:
                    try:
                        candles.append({"t": row["Date"], "o": float(row["Open"]),
                                        "h": float(row["High"]), "l": float(row["Low"]),
                                        "c": float(row["Close"]),
                                        "v": float(row.get("Volume") or 0)})
                    except Exception:
                        continue
                if candles:
                    source = "Stooq daily data"
            except Exception as e:
                errors.append(str(e)[:80])
        if not candles and symbol == "XAUUSD":
            candles = await _kraken(c, "PAXGUSD", interval, limit)
            source = "Kraken PAXG (tokenized gold, tracks spot)"
    if len(candles) < 5:
        raise ValueError("Market data unavailable right now. " + "; ".join(errors))
    return _store(key, {"symbol": symbol, "label": meta["label"], "kind": meta["kind"],
                        "source": source, "candles": candles})

async def market_overview():
    out = []
    for sym in SYMBOLS:
        try:
            d = await fetch_candles(sym, "1h", 50)
            cs = d["candles"]
            last, prev = cs[-1]["c"], cs[-25]["c"] if len(cs) > 25 else cs[0]["c"]
            out.append({"symbol": sym, "label": d["label"], "kind": d["kind"],
                        "price": last, "changePct": round((last - prev) / prev * 100, 2) if prev else 0,
                        "source": d["source"]})
        except Exception as e:
            out.append({"symbol": sym, "label": SYMBOLS[sym]["label"],
                        "kind": SYMBOLS[sym]["kind"], "error": str(e)[:100]})
    return out

# --- indicators (pure, testable) ---
def sma(vals, n):
    return sum(vals[-n:]) / n if len(vals) >= n else None

def ema_series(vals, n):
    if not vals:
        return []
    k = 2 / (n + 1); out = [vals[0]]
    for v in vals[1:]:
        out.append(v * k + out[-1] * (1 - k))
    return out

def rsi(vals, n=14):
    if len(vals) < n + 1:
        return None
    gains = losses = 0.0
    for i in range(-n, 0):
        d = vals[i] - vals[i - 1]
        gains += max(d, 0); losses += max(-d, 0)
    if losses == 0:
        return 100.0
    rs = (gains / n) / (losses / n)
    return 100 - 100 / (1 + rs)

def macd(vals):
    if len(vals) < 35:
        return None
    fast, slow = ema_series(vals, 12), ema_series(vals, 26)
    line = [f - s for f, s in zip(fast, slow)]
    sig = ema_series(line, 9)
    return {"line": line[-1], "signal": sig[-1], "hist": line[-1] - sig[-1]}

def atr(candles, n=14):
    if len(candles) < n + 1:
        return None
    trs = []
    for i in range(-n, 0):
        c, p = candles[i], candles[i - 1]
        trs.append(max(c["h"] - c["l"], abs(c["h"] - p["c"]), abs(c["l"] - p["c"])))
    return sum(trs) / n

def analyze(candles, symbol=""):
    closes = [c["c"] for c in candles]
    price = closes[-1]
    s20, s50 = sma(closes, 20), sma(closes, 50)
    e12, e26 = ema_series(closes, 12)[-1], ema_series(closes, 26)[-1]
    r = rsi(closes); m = macd(closes); a = atr(candles)
    hi = max(c["h"] for c in candles[-50:]); lo = min(c["l"] for c in candles[-50:])
    mom = (price - closes[-24]) / closes[-24] * 100 if len(closes) > 24 else 0
    score = 0; reasons = []
    if s20 and s50:
        if s20 > s50 * 1.0005: score += 2; reasons.append("SMA20 above SMA50 (uptrend structure)")
        elif s20 < s50 * 0.9995: score -= 2; reasons.append("SMA20 below SMA50 (downtrend structure)")
        else: reasons.append("SMA20 flat against SMA50 (no trend)")
    if e12 > e26 * 1.0005: score += 1; reasons.append("EMA12 above EMA26")
    elif e12 < e26 * 0.9995: score -= 1; reasons.append("EMA12 below EMA26")
    if r is not None:
        if r < 30: score += 1; reasons.append(f"RSI {r:.0f} oversold")
        elif r > 70: score -= 1; reasons.append(f"RSI {r:.0f} overbought")
        elif r > 55: score += 1; reasons.append(f"RSI {r:.0f} bullish momentum")
        elif r < 45: score -= 1; reasons.append(f"RSI {r:.0f} weak momentum")
    if m:
        if m["hist"] > price * 0.0002: score += 1; reasons.append("MACD histogram positive")
        elif m["hist"] < -price * 0.0002: score -= 1; reasons.append("MACD histogram negative")
    vol_pct = (a / price * 100) if a and price else 0
    risk_level = "high" if vol_pct > 2.5 else "medium" if vol_pct > 1 else "low"
    sentiment = max(-100, min(100, round(mom * 8)))
    agents = [
        {"name": "Technical Analyst", "score": score,
         "note": "; ".join(reasons) or "Not enough structure yet."},
        {"name": "News Analyst", "score": 0,
         "note": "Live news feed is not connected yet, so this agent stays neutral instead of guessing."},
        {"name": "Sentiment Analyst", "score": 1 if sentiment > 25 else -1 if sentiment < -25 else 0,
         "note": f"Price momentum sentiment {sentiment:+d}/100 over the recent window."},
        {"name": "Risk Manager", "score": -1 if risk_level == "high" else 0,
         "note": f"Volatility (ATR) {vol_pct:.2f}% of price - {risk_level} risk. Suggested max risk per paper trade: 1-2% of account."},
        {"name": "Strategy Analyst", "score": 1 if score >= 3 else -1 if score <= -3 else 0,
         "note": "Trend-following rules agree." if abs(score) >= 3 else "Trend rules are mixed; no clean setup."},
    ]
    total = sum(x["score"] for x in agents)
    if total >= 4:
        verdict = "BUY BIAS"
    elif total <= -4:
        verdict = "SELL BIAS"
    else:
        verdict = "NO TRADE"
    conf = min(90, 40 + abs(total) * 8) if verdict != "NO TRADE" else max(35, 70 - abs(total) * 8)
    return {
        "symbol": symbol, "price": price, "verdict": verdict, "confidence": conf,
        "agents": agents,
        "indicators": {"sma20": s20, "sma50": s50, "ema12": e12, "ema26": e26,
                       "rsi": round(r, 1) if r is not None else None,
                       "macdHist": m["hist"] if m else None,
                       "atr": a, "support": lo, "resistance": hi,
                       "momentumPct": round(mom, 2)},
        "plan": {"entryZone": [round(price * 0.998, 6), round(price * 1.002, 6)],
                 "invalidation": round(lo, 6) if verdict == "BUY BIAS" else round(hi, 6),
                 "note": "Paper-trading analysis only. Not financial advice, no profit guarantee."},
    }

# --- paper account (owner-only rows) ---
def _ensure_account(c, user_id):
    row = c.execute("SELECT cash FROM paper_accounts WHERE user_id=?", (user_id,)).fetchone()
    if not row:
        c.execute("INSERT INTO paper_accounts (user_id,cash,created,updated) VALUES (?,?,?,?)",
                  (user_id, START_CASH, int(time.time()), int(time.time())))
        return START_CASH
    return float(row[0])

def account_state(user_id, prices=None):
    prices = prices or {}
    c = connect()
    try:
        cash = _ensure_account(c, user_id); c.commit()
        pos = c.execute("SELECT symbol,qty,avg_price FROM paper_positions WHERE user_id=? ORDER BY symbol",
                        (user_id,)).fetchall()
        trades = c.execute("SELECT id,symbol,side,qty,price,fee,pnl,note,created FROM paper_trades WHERE user_id=? ORDER BY created DESC LIMIT 50",
                           (user_id,)).fetchall()
        journal = c.execute("SELECT id,title,body,created FROM journal_entries WHERE user_id=? ORDER BY created DESC LIMIT 50",
                            (user_id,)).fetchall()
    finally:
        c.close()
    positions, exposure = [], 0.0
    for sym, qty, avg in pos:
        px = prices.get(sym, avg); val = qty * px; exposure += val
        positions.append({"symbol": sym, "qty": qty, "avgPrice": avg, "price": px,
                          "value": round(val, 2), "pnl": round((px - avg) * qty, 2),
                          "pnlPct": round((px - avg) / avg * 100, 2) if avg else 0})
    equity = cash + exposure
    warnings = []
    if equity > 0 and exposure / equity > 0.7:
        warnings.append("Exposure above 70% of equity - risk manager suggests trimming.")
    for p in positions:
        if equity > 0 and p["value"] / equity > 0.35:
            warnings.append(f"{p['symbol']} is over 35% of equity - concentration risk.")
    realized = sum(t[6] or 0 for t in trades)
    wins = sum(1 for t in trades if t[2] == "sell" and (t[6] or 0) > 0)
    sells = sum(1 for t in trades if t[2] == "sell")
    return {"cash": round(cash, 2), "equity": round(equity, 2),
            "exposure": round(exposure, 2), "positions": positions,
            "trades": [{"id": t[0], "symbol": t[1], "side": t[2], "qty": t[3],
                        "price": t[4], "fee": t[5], "pnl": t[6], "note": t[7],
                        "created": t[8]} for t in trades],
            "journal": [{"id": j[0], "title": j[1], "body": j[2], "created": j[3]} for j in journal],
            "stats": {"realizedPnl": round(realized, 2), "sells": sells,
                      "winRate": round(wins / sells * 100) if sells else None,
                      "totalReturnPct": round((equity - START_CASH) / START_CASH * 100, 2)},
            "riskWarnings": warnings, "paper": True}

def place_trade(user_id, symbol, side, usd=None, qty=None, price=None, note=""):
    symbol = (symbol or "").upper(); side = (side or "").lower()
    if symbol not in SYMBOLS:
        raise ValueError("Unknown symbol.")
    if side not in ("buy", "sell"):
        raise ValueError("Side must be buy or sell.")
    if not price or price <= 0:
        raise ValueError("Live price unavailable.")
    if qty is None:
        if not usd or usd <= 0:
            raise ValueError("Enter an amount in USD.")
        qty = usd / price
    qty = float(qty)
    if qty <= 0:
        raise ValueError("Quantity must be positive.")
    gross = qty * price; fee = gross * FEE_RATE
    c = connect()
    try:
        cash = _ensure_account(c, user_id)
        row = c.execute("SELECT qty,avg_price FROM paper_positions WHERE user_id=? AND symbol=?",
                        (user_id, symbol)).fetchone()
        held, avg = (float(row[0]), float(row[1])) if row else (0.0, 0.0)
        pnl = 0.0
        if side == "buy":
            if gross + fee > cash:
                raise ValueError(f"Not enough paper cash (${cash:,.2f} available).")
            cash -= gross + fee
            new_qty = held + qty
            new_avg = (held * avg + gross) / new_qty
            if row:
                c.execute("UPDATE paper_positions SET qty=?,avg_price=? WHERE user_id=? AND symbol=?",
                          (new_qty, new_avg, user_id, symbol))
            else:
                c.execute("INSERT INTO paper_positions (user_id,symbol,qty,avg_price) VALUES (?,?,?,?)",
                          (user_id, symbol, new_qty, new_avg))
        else:
            if qty > held + 1e-12:
                raise ValueError(f"You only hold {held} {symbol} in paper account.")
            pnl = (price - avg) * qty - fee
            cash += gross - fee
            left = held - qty
            if left <= 1e-12:
                c.execute("DELETE FROM paper_positions WHERE user_id=? AND symbol=?", (user_id, symbol))
            else:
                c.execute("UPDATE paper_positions SET qty=? WHERE user_id=? AND symbol=?",
                          (left, user_id, symbol))
        c.execute("UPDATE paper_accounts SET cash=?,updated=? WHERE user_id=?",
                  (cash, int(time.time()), user_id))
        tid = uuid.uuid4().hex[:16]
        c.execute("INSERT INTO paper_trades (id,user_id,symbol,side,qty,price,fee,pnl,note,created) VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (tid, user_id, symbol, side, qty, price, round(fee, 4), round(pnl, 2),
                   str(note or "")[:300], int(time.time())))
        c.commit()
    finally:
        c.close()
    return {"tradeId": tid, "symbol": symbol, "side": side, "qty": qty,
            "price": price, "fee": round(fee, 4), "pnl": round(pnl, 2)}

def reset_account(user_id):
    c = connect()
    try:
        _ensure_account(c, user_id)
        c.execute("DELETE FROM paper_positions WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM paper_trades WHERE user_id=?", (user_id,))
        c.execute("UPDATE paper_accounts SET cash=?,updated=? WHERE user_id=?",
                  (START_CASH, int(time.time()), user_id))
        c.commit()
    finally:
        c.close()
    return {"cash": START_CASH}

def add_journal(user_id, title, body):
    title, body = str(title or "").strip()[:160], str(body or "").strip()[:4000]
    if not title and not body:
        raise ValueError("Write something first.")
    jid = uuid.uuid4().hex[:16]
    c = connect()
    try:
        c.execute("INSERT INTO journal_entries (id,user_id,title,body,created) VALUES (?,?,?,?,?)",
                  (jid, user_id, title or "Journal note", body, int(time.time())))
        c.commit()
    finally:
        c.close()
    return {"id": jid}

def journal_insights(user_id):
    st = account_state(user_id)
    trades, sells = st["trades"], [t for t in st["trades"] if t["side"] == "sell"]
    notes = []
    if not trades:
        notes.append("No paper trades yet. Start small and journal every entry reason.")
    if sells:
        losses = [t for t in sells if (t["pnl"] or 0) < 0]
        notes.append(f"{len(sells)} closed trades, win rate {st['stats']['winRate']}%, realized PnL ${st['stats']['realizedPnl']}.")
        if losses:
            worst = min(losses, key=lambda t: t["pnl"])
            notes.append(f"Worst closed trade: {worst['symbol']} ${worst['pnl']}. Review its journal note before repeating that setup.")
    if st["riskWarnings"]:
        notes.extend(st["riskWarnings"])
    if not st["journal"]:
        notes.append("Journal is empty - mistakes repeat when reasons are not written down.")
    return {"insights": notes, "stats": st["stats"]}

# --- strategy builder + backtest ---
def parse_strategy(text):
    t = (text or "").lower()
    rules = {"entry": [], "exit": [], "raw": text}
    m = re.search(r"rsi\s*(?:below|under|<)\s*(\d+)", t)
    if m: rules["entry"].append({"type": "rsi_below", "value": int(m.group(1))})
    m = re.search(r"rsi\s*(?:above|over|>)\s*(\d+)", t)
    if m: rules["exit"].append({"type": "rsi_above", "value": int(m.group(1))})
    if "ema" in t and ("cross" in t or "above" in t):
        rules["entry"].append({"type": "ema_cross_up"})
        rules["exit"].append({"type": "ema_cross_down"})
    m = re.search(r"(?:sma|moving average)\s*(\d+)", t)
    if m or "trend" in t:
        n = int(m.group(1)) if m else 50
        rules["entry"].append({"type": "price_above_sma", "value": n})
        rules["exit"].append({"type": "price_below_sma", "value": n})
    m = re.search(r"stop\s*loss\s*(\d+(?:\.\d+)?)\s*%", t)
    if m: rules["stopLossPct"] = float(m.group(1))
    m = re.search(r"take\s*profit\s*(\d+(?:\.\d+)?)\s*%", t)
    if m: rules["takeProfitPct"] = float(m.group(1))
    if not rules["entry"]:
        rules["entry"] = [{"type": "ema_cross_up"}]
        rules["exit"] = [{"type": "ema_cross_down"}]
        rules["assumed"] = "No clear rule found, so EMA 12/26 crossover was assumed."
    return rules

def _signal(rules_list, closes, i, prev_fast=None, prev_slow=None):
    for r in rules_list:
        if r["type"] == "rsi_below":
            v = rsi(closes[:i + 1])
            if v is None or v >= r["value"]: return False
        elif r["type"] == "rsi_above":
            v = rsi(closes[:i + 1])
            if v is None or v <= r["value"]: return False
        elif r["type"] in ("ema_cross_up", "ema_cross_down"):
            f = ema_series(closes[:i + 1], 12); s = ema_series(closes[:i + 1], 26)
            if len(f) < 2: return False
            if r["type"] == "ema_cross_up" and not (f[-2] <= s[-2] and f[-1] > s[-1]): return False
            if r["type"] == "ema_cross_down" and not (f[-2] >= s[-2] and f[-1] < s[-1]): return False
        elif r["type"] in ("price_above_sma", "price_below_sma"):
            v = sma(closes[:i + 1], r["value"])
            if v is None: return False
            if r["type"] == "price_above_sma" and closes[i] <= v: return False
            if r["type"] == "price_below_sma" and closes[i] >= v: return False
    return True

def backtest(candles, rules, start_cash=START_CASH):
    closes = [c["c"] for c in candles]
    cash, qty, entry = start_cash, 0.0, 0.0
    trades, peak, max_dd = [], start_cash, 0.0
    for i in range(30, len(candles)):
        price = closes[i]
        equity = cash + qty * price
        peak = max(peak, equity)
        if peak: max_dd = max(max_dd, (peak - equity) / peak * 100)
        if qty == 0 and _signal(rules["entry"], closes, i):
            qty = cash * 0.98 / price; entry = price; cash -= qty * price * (1 + FEE_RATE)
            trades.append({"side": "buy", "price": price, "at": candles[i]["t"]})
        elif qty > 0:
            sl = rules.get("stopLossPct"); tp = rules.get("takeProfitPct")
            hit = (sl and price <= entry * (1 - sl / 100)) or (tp and price >= entry * (1 + tp / 100))
            if hit or _signal(rules["exit"], closes, i):
                pnl = (price - entry) * qty - price * qty * FEE_RATE
                cash += qty * price * (1 - FEE_RATE); qty = 0.0
                trades.append({"side": "sell", "price": price, "at": candles[i]["t"],
                               "pnl": round(pnl, 2)})
    final = cash + qty * closes[-1]
    sells = [t for t in trades if t["side"] == "sell"]
    wins = sum(1 for t in sells if t.get("pnl", 0) > 0)
    buy_hold = (closes[-1] - closes[30]) / closes[30] * 100
    return {"startCash": start_cash, "finalEquity": round(final, 2),
            "returnPct": round((final - start_cash) / start_cash * 100, 2),
            "buyHoldPct": round(buy_hold, 2), "trades": len(sells),
            "winRate": round(wins / len(sells) * 100) if sells else None,
            "maxDrawdownPct": round(max_dd, 2), "openPosition": qty > 0,
            "recentTrades": trades[-12:],
            "note": "Backtest on fetched history. Past results do not guarantee future results."}
