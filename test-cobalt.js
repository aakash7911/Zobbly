const axios = require('axios');

async function testCobalt() {
    try {
        const res = await axios.post('https://api.cobalt.tools/api/json', {
            url: "https://www.youtube.com/watch?v=dQw4w9WgXcQ"
        }, {
            headers: {
                'Accept': 'application/json',
                'Content-Type': 'application/json'
            }
        });
        console.log(res.data);
    } catch(e) {
        console.error("Cobalt Error:", e.response ? e.response.data : e.message);
    }
}
testCobalt();
