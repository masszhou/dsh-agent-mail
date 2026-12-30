export default {
  fetch(request) {
    const headers = {
      "Cache-Control":"no-store", "X-Robots-Tag":"noindex, nofollow, noarchive",
      "X-Content-Type-Options":"nosniff", "Referrer-Policy":"no-referrer",
      "Content-Security-Policy":"default-src 'none'; frame-ancestors 'none'; sandbox",
      "Content-Type":"text/plain; charset=utf-8"
    };
    const send=(status,text)=>new Response(request.method==="HEAD" ? null : text,{status,headers});
    if (files === null) return send(410,"Gone");
    if (request.method!=="GET" && request.method!=="HEAD") {
      headers.Allow="GET, HEAD";
      return send(405,"Method Not Allowed");
    }
    const hit=files.get(new URL(request.url).pathname);
    if (!hit) return send(404,"Not Found");
    headers["Content-Type"]=hit[0]+"; charset=utf-8";
    return send(200,hit[1]);
  }
};
