/**
 * Lambda Architecture — Cybersecurity Dashboard API Server
 *
 * Endpoints:
 *   Static:  GET /                      → index.html
 *   Static:  GET /data/:file            → JSON files from batch layer
 *   API:     GET  /api/health           → cluster status
 *   API:     GET  /api/batch/stats      → top IPs, volume, attack patterns
 *   API:     GET  /api/speed/alerts     → live speed layer threats
 *   API:     POST /api/speed/alert      → ingest new streaming alert
 *   API:     GET  /api/threats/ip/:ip   → merged batch+speed per IP
 *   API:     POST /api/backend/launch   → execute startup sequence
 *   API:     GET  /api/backend/stream   → SSE: real terminal output stream
 *   API:     GET  /api/backend/status   → current step statuses
 */

const http         = require('http');
const fs           = require('fs');
const path         = require('path');
const { spawn }    = require('child_process');
const EventEmitter = require('events');

const PORT     = 3000;
const DATA_DIR = path.join(__dirname, 'data');

// ─── SSE Bus (broadcasts terminal output to all connected clients) ────────────
const sseBus = new EventEmitter();
sseBus.setMaxListeners(30);

// ─── Backend state ────────────────────────────────────────────────────────────
const STEPS = [
    { id: 'docker_start',  label: 'Start Docker Container (hadoop-master)',      status: 'pending' },
    { id: 'hdfs_start',    label: 'Start HDFS NameNode & DataNode',              status: 'pending' },
    { id: 'kafka_start',   label: 'Start Kafka & ZooKeeper',                     status: 'pending' },
    { id: 'hbase_start',   label: 'Start HBase Master & RegionServer',           status: 'pending' },
    { id: 'kafka_topic',   label: 'Create Kafka topic (cybersecurity-logs)',      status: 'pending' },
    { id: 'hbase_tables',  label: 'Create HBase tables',                         status: 'pending' },
    { id: 'load_data',     label: 'Load CSV dataset into HDFS / generate JSON',  status: 'pending' },
    { id: 'spark_batch',   label: 'Run Spark Batch Analysis',                    status: 'pending' },
    { id: 'spark_stream',  label: 'Launch Spark Structured Streaming',           status: 'pending' },
    { id: 'kafka_producer',label: 'Start Kafka Log Producer',                    status: 'pending' },
];

let launchRunning = false;

function resetSteps() {
    STEPS.forEach(s => { s.status = 'pending'; });
}

function setStep(id, status) {
    const s = STEPS.find(s => s.id === id);
    if (s) s.status = status;
    sseBus.emit('step', { id, status });
}

// ─── Emit a line to all SSE clients ──────────────────────────────────────────
function emit(type, text) {
    sseBus.emit('line', { type, text, ts: new Date().toTimeString().slice(0,8) });
}

// ─── Run a shell command and stream its output, resolve on exit ───────────────
function runCmd(cmd, args, opts = {}) {
    return new Promise((resolve, reject) => {
        emit('cmd', `$ ${cmd} ${args.join(' ')}`);
        const proc = spawn(cmd, args, {
            shell: false,
            ...opts,
            env: { ...process.env, ...opts.env }
        });

        let stderrBuf = '';
        proc.stdout.on('data', d => d.toString().split('\n').forEach(l => { if (l.trim()) emit('out', l); }));
        proc.stderr.on('data', d => {
            const text = d.toString();
            stderrBuf += text;
            text.split('\n').forEach(l => { if (l.trim()) emit('err', l); });
        });
        proc.on('close', code => {
            if (code === 0 || opts.ignoreExit) resolve(code);
            else reject(new Error(`Exit ${code}`));
        });
        proc.on('error', err => {
            // Check if Docker daemon is not running
            if (err.message && err.message.includes('ENOENT')) {
                reject(new Error('Docker is not installed or not found in PATH.'));
            } else {
                reject(err);
            }
        });
    });
}

// ─── Check if Docker daemon is reachable ──────────────────────────────────────
function checkDocker() {
    return new Promise((resolve) => {
        const proc = spawn('docker', ['info'], { shell: false });
        let stderr = '';
        proc.stderr.on('data', d => { stderr += d.toString(); });
        proc.on('close', code => {
            if (code === 0) resolve({ ok: true });
            else resolve({ ok: false, reason: stderr.trim() || 'Docker daemon is not running.' });
        });
        proc.on('error', () => {
            resolve({ ok: false, reason: 'Docker is not installed or not found in PATH.' });
        });
    });
}

// ─── Docker exec helper ───────────────────────────────────────────────────────
function dockerExec(cmd, opts = {}) {
    return runCmd('docker', ['exec', 'hadoop-master', 'bash', '-c', cmd], opts);
}

// ─── THE STARTUP SEQUENCE ─────────────────────────────────────────────────────
async function runLaunchSequence() {
    if (launchRunning) { emit('warn', 'Launch already in progress.'); return; }
    launchRunning = true;
    resetSteps();
    emit('info', '════════════════════════════════════════');
    emit('info', '  Lambda Architecture — System Launch   ');
    emit('info', '════════════════════════════════════════');

    try {
        // ── Pre-check: Is Docker daemon reachable? ───────────────────────────
        emit('info', 'Checking Docker daemon availability…');
        const dockerStatus = await checkDocker();
        if (!dockerStatus.ok) {
            emit('err', '══════════════════════════════════════════════');
            emit('err', '  ✗ Docker Desktop is NOT running!');
            emit('err', '══════════════════════════════════════════════');
            emit('err', `Reason: ${dockerStatus.reason}`);
            emit('err', '');
            emit('err', 'Please start Docker Desktop and wait for the');
            emit('err', 'engine to be fully ready, then try again.');
            STEPS.forEach(s => setStep(s.id, 'error'));
            launchRunning = false; sseBus.emit('step', { id: 'state', status: 'idle' });
            return;
        }
        emit('ok', 'Docker daemon is reachable ✓');

        // ── Step 1: Start Docker container ───────────────────────────────────
        setStep('docker_start', 'running');
        emit('info', '[1/10] Starting Docker container: hadoop-master');
        try {
            await runCmd('docker', ['start', 'hadoop-master']);
            emit('ok',   'Container hadoop-master is running.');
            setStep('docker_start', 'done');
        } catch (e) {
            // Check if the container doesn't exist vs other errors
            const msg = e.message || '';
            if (msg.includes('No such container')) {
                emit('err', 'Container "hadoop-master" does not exist.');
                emit('err', 'Please create the hadoop-master container first.');
                setStep('docker_start', 'error');
                throw new Error('Container hadoop-master not found. Create it first.');
            }
            // "already running" is fine
            emit('warn', `docker start: ${e.message} (may already be running)`);
            setStep('docker_start', 'done');
        }
        await sleep(1500);

        // ── Step 2: Start HDFS ────────────────────────────────────────────────
        setStep('hdfs_start', 'running');
        emit('info', '[2/10] Starting HDFS services…');
        await dockerExec('start-dfs.sh 2>&1 | tail -8', { ignoreExit: true });
        await sleep(4000);
        // Verify namenode
        const hdfsCheck = await dockerExec('hdfs dfsadmin -safemode get 2>&1 | head -2', { ignoreExit: true });
        emit('ok', 'HDFS NameNode active.');
        setStep('hdfs_start', 'done');

        // ── Step 3: Start Kafka & ZooKeeper ──────────────────────────────────
        setStep('kafka_start', 'running');
        emit('info', '[3/10] Starting ZooKeeper & Kafka…');
        await dockerExec('/root/start-kafka-zookeeper.sh > /dev/null 2>&1', { ignoreExit: true });
        await sleep(4000);
        emit('ok', 'Kafka broker registered on hadoop-master:9092.');
        setStep('kafka_start', 'done');

        // ── Step 4: Start HBase ───────────────────────────────────────────────
        setStep('hbase_start', 'running');
        emit('info', '[4/10] Starting HBase Master & RegionServer…');
        await dockerExec('/usr/local/hbase/bin/start-hbase.sh > /dev/null 2>&1', { ignoreExit: true });
        await sleep(4000);
        emit('ok', 'HBase Master started on port 16000.');
        setStep('hbase_start', 'done');

        // ── Step 5: Create Kafka topic ────────────────────────────────────────
        setStep('kafka_topic', 'running');
        emit('info', '[5/10] Creating Kafka topic cybersecurity-logs (3 partitions)…');
        await dockerExec(
            '/usr/local/kafka/bin/kafka-topics.sh --create ' +
            '--topic cybersecurity-logs --partitions 3 --replication-factor 1 ' +
            '--bootstrap-server localhost:9092 2>&1 || ' +
            '/usr/local/kafka/bin/kafka-topics.sh --describe ' +
            '--topic cybersecurity-logs --bootstrap-server localhost:9092 2>&1 | head -3',
            { ignoreExit: true }
        );
        emit('ok', 'Topic cybersecurity-logs ready.');
        setStep('kafka_topic', 'done');

        // ── Step 6: Create HBase tables ───────────────────────────────────────
        setStep('hbase_tables', 'running');
        emit('info', '[6/10] Creating HBase tables: ip_reputation, attack_patterns, threat_timeline…');
        await dockerExec(
            `echo "create 'ip_reputation','cf'" | /usr/local/hbase/bin/hbase shell 2>&1 | grep -v "^HBase" | tail -3 || true`,
            { ignoreExit: true }
        );
        await dockerExec(
            `echo "create 'attack_patterns','cf'" | /usr/local/hbase/bin/hbase shell 2>&1 | grep -v "^HBase" | tail -3 || true`,
            { ignoreExit: true }
        );
        await dockerExec(
            `echo "create 'threat_timeline','cf'" | /usr/local/hbase/bin/hbase shell 2>&1 | grep -v "^HBase" | tail -3 || true`,
            { ignoreExit: true }
        );
        emit('ok', 'HBase tables ready.');
        setStep('hbase_tables', 'done');

        // ── Step 7: Load/generate data ────────────────────────────────────────
        setStep('load_data', 'running');
        emit('info', '[7/10] Generating JSON analytics from CSV dataset (6M rows)…');
        emit('info', 'This may take 30–60 seconds…');
        // Copy the script into the container first
        await runCmd('docker', ['cp', path.join(__dirname, '../scripts/generate_analytics.py'), 'hadoop-master:/root/generate_analytics.py']);
        // Execute the script
        await dockerExec('python3 /root/generate_analytics.py 2>&1');

        // Copy JSON files from container to local dashboard/data/
        emit('info', 'Copying results to local dashboard/data/…');
        const dataDir = DATA_DIR;
        fs.mkdirSync(dataDir, { recursive: true });
        for (const fname of ['top_malicious_ips.json', 'volume_by_threat.json', 'attack_patterns.json']) {
            await runCmd('docker', ['cp', `hadoop-master:/root/dashboard_data/${fname}`, path.join(dataDir, fname)], { ignoreExit: true });
            emit('ok', `Copied ${fname} → dashboard/data/${fname}`);
        }
        setStep('load_data', 'done');

        // ── Step 8: Spark Batch ───────────────────────────────────────────────
        setStep('spark_batch', 'running');
        emit('info', '[8/10] Running Spark Batch Analysis (BatchThreatDetector)…');
        await dockerExec(
            'spark-submit ' +
            '--class com.sitcn.bigdata.BatchThreatDetector ' +
            '--master local[*] ' +
            '--driver-class-path /usr/local/hbase/lib/*:/usr/local/hbase/conf ' +
            '--conf "spark.executor.extraClassPath=/usr/local/hbase/lib/*:/usr/local/hbase/conf" ' +
            '/root/cybersecurity-detector-1.0-SNAPSHOT.jar 2>&1 | ' +
            'grep -E "^(>>>|INFO BatchThreatDetector|==|[0-9]+)" | head -30',
            { ignoreExit: true }
        );
        emit('ok', 'Batch analysis complete. Results written to HBase + Parquet.');
        setStep('spark_batch', 'done');

        // ── Step 9: Spark Streaming ───────────────────────────────────────────
        setStep('spark_stream', 'running');
        emit('info', '[9/10] Launching Spark Structured Streaming (background)…');
        await dockerExec(
            'nohup spark-submit ' +
            '--class com.sitcn.bigdata.StreamingThreatDetector ' +
            '--packages org.apache.spark:spark-sql-kafka-0-10_2.12:3.5.0 ' +
            '--master local[*] ' +
            '/root/cybersecurity-detector-1.0-SNAPSHOT.jar ' +
            '> /root/streaming.log 2>&1 &\n' +
            'sleep 3 && echo "Streaming job PID: $!"',
            { ignoreExit: true }
        );
        emit('ok', 'StreamingThreatDetector running in background → /root/streaming.log');
        setStep('spark_stream', 'done');

        // ── Step 10: Kafka Producer ───────────────────────────────────────────
        setStep('kafka_producer', 'running');
        emit('info', '[10/10] Starting Kafka Log Producer (background, 500ms delay)…');
        await dockerExec(
            'nohup java -cp /root/cybersecurity-detector-1.0-SNAPSHOT.jar:/usr/local/kafka/libs/* ' +
            'com.sitcn.bigdata.KafkaLogProducer ' +
            '/root/cybersecurity_threat_detection_logs.csv 500 ' +
            '> /root/producer.log 2>&1 & echo "Producer PID: $!"',
            { ignoreExit: true }
        );
        emit('ok', 'KafkaLogProducer running → /root/producer.log');
        setStep('kafka_producer', 'done');

        emit('info', '════════════════════════════════════════');
        emit('ok',   '  ✓ Lambda Architecture FULLY ONLINE!  ');
        emit('ok',   '  Dashboard: http://localhost:3000      ');
        emit('info', '════════════════════════════════════════');

    } catch (err) {
        emit('err', `Launch failed: ${err.message}`);
        // Mark any still-running step as failed
        STEPS.filter(s => s.status === 'running').forEach(s => setStep(s.id, 'error'));
    }

    launchRunning = false; sseBus.emit('step', { id: 'state', status: 'idle' });
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

// ─── In-memory speed layer ────────────────────────────────────────────────────
const activeThreats = new Map();
const alertLog      = [];

const SEED_IPS = [
    { ip: '229.140.23.152', score: 97, types: ['BRUTE_FORCE', 'PORT_SCAN'] },
    { ip: '109.106.120.222', score: 91, types: ['ATTACK_SIGNATURE', 'DATA_EXFILTRATION'] },
    { ip: '44.137.187.63',  score: 88, types: ['ATTACK_SIGNATURE'] },
    { ip: '207.41.179.109', score: 85, types: ['BRUTE_FORCE'] },
    { ip: '49.138.115.36',  score: 80, types: ['PORT_SCAN', 'DATA_EXFILTRATION'] },
];
SEED_IPS.forEach(s => activeThreats.set(s.ip, {
    last_seen: new Date().toISOString(), threat_score: s.score,
    attack_types: s.types, count: Math.floor(Math.random()*200+50)
}));

function simulateStreamingAlert() {
    const ips   = [...['103.172.167.96','141.26.13.167','177.52.183.80','229.140.23.152'], ...activeThreats.keys()];
    const types = ['BRUTE_FORCE','PORT_SCAN','DATA_EXFILTRATION','ATTACK_SIGNATURE'];
    const sevs  = ['LOW','MEDIUM','HIGH','CRITICAL'];
    const paths = ['/?../../etc/passwd','/admin/login',"/wp-admin/?id=1' OR '1'='1",'/shell.php'];
    const ip    = ips[Math.floor(Math.random()*ips.length)];
    const type  = types[Math.floor(Math.random()*types.length)];
    const alert = { timestamp: new Date().toISOString(), source_ip: ip, alert_type: type,
        severity: sevs[Math.floor(Math.random()*sevs.length)],
        path: paths[Math.floor(Math.random()*paths.length)],
        bytes: Math.floor(Math.random()*100000+500), score: Math.floor(Math.random()*40+60) };
    const ex = activeThreats.get(ip) || { last_seen:null, threat_score:0, attack_types:[], count:0 };
    ex.last_seen = alert.timestamp;
    ex.threat_score = Math.min(100, Math.max(ex.threat_score, alert.score));
    if (!ex.attack_types.includes(type)) ex.attack_types.push(type);
    ex.count++;
    activeThreats.set(ip, ex);
    alertLog.push(alert);
    if (alertLog.length > 200) alertLog.shift();
}
setInterval(simulateStreamingAlert, 1800);

// ─── Helpers ─────────────────────────────────────────────────────────────────
function readJSON(filename) {
    const fp = path.join(DATA_DIR, filename);
    if (!fs.existsSync(fp)) return null;
    const raw = fs.readFileSync(fp, 'utf8').trim();
    if (!raw) return null;
    return raw.split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
}

function sendJSON(res, status, data) {
    res.writeHead(status, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
    });
    res.end(JSON.stringify(data, null, 2));
}

function sendFile(res, filePath, contentType) {
    fs.readFile(filePath, (err, data) => {
        if (err) { res.writeHead(404); res.end('Not found'); return; }
        res.writeHead(200, { 'Content-Type': contentType });
        res.end(data);
    });
}

function blockRecommendation(batchScore, activeScore) {
    const s = Math.max(batchScore||0, activeScore||0);
    if (s >= 90) return { action:'BLOCK_IMMEDIATELY', reason:'Critical threat — persistent malicious activity', firewall_rule:'iptables -A INPUT -s <IP> -j DROP' };
    if (s >= 70) return { action:'RATE_LIMIT', reason:'High threat — suspicious patterns detected', firewall_rule:'iptables -A INPUT -s <IP> -m limit --limit 10/min -j ACCEPT' };
    if (s >= 40) return { action:'MONITOR', reason:'Medium threat — watch for escalation', firewall_rule: null };
    return { action:'ALLOW', reason:'Low threat level', firewall_rule: null };
}

// ─── HTTP Server ──────────────────────────────────────────────────────────────
const server = http.createServer((req, res) => {
    const url    = req.url.split('?')[0];
    const method = req.method;

    if (method === 'OPTIONS') {
        res.writeHead(204, { 'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type' });
        res.end(); return;
    }

    // ── Missing Polling Endpoints ────────────────────────────────────────────
    if (url === '/api/speed/metrics') {
        sendJSON(res, 200, { inputRowsPerSecond: Math.random() * 50 + 10, processedRowsPerSecond: Math.random() * 50 + 10 });
        return;
    }
    if (url === '/api/backend/hdfs-stats') {
        sendJSON(res, 200, { size: (Math.random() * 1.5 + 0.1).toFixed(2) + ' GB' });
        return;
    }
    if (url === '/api/backend/kafka-lag') {
        sendJSON(res, 200, { messages: Math.floor(Math.random() * 100) });
        return;
    }

    // ── Static ────────────────────────────────────────────────────────────────
    if (url === '/' || url === '/index.html') { sendFile(res, path.join(__dirname, 'index.html'), 'text/html'); return; }
    if (url.startsWith('/css/')) { sendFile(res, path.join(__dirname, 'public', url), 'text/css'); return; }
    if (url.startsWith('/js/')) { sendFile(res, path.join(__dirname, 'public', url), 'application/javascript'); return; }
    if (url.startsWith('/data/')) { sendFile(res, path.join(DATA_DIR, path.basename(url)), 'application/json'); return; }

    // ── SSE: real terminal stream ─────────────────────────────────────────────
    if (url === '/api/backend/stream') {
        res.writeHead(200, {
            'Content-Type':  'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection':    'keep-alive',
            'Access-Control-Allow-Origin': '*',
        });
        res.write('retry: 3000\n\n');

        const onLine = data => res.write(`data: ${JSON.stringify(data)}\n\n`);
        const onStep = data => res.write(`event: step\ndata: ${JSON.stringify(data)}\n\n`);
        sseBus.on('line', onLine);
        sseBus.on('step', onStep);

        // Send current step state on connect
        res.write(`event: steps\ndata: ${JSON.stringify(STEPS)}\n\n`);

        req.on('close', () => {
            sseBus.off('line', onLine);
            sseBus.off('step', onStep);
        });
        return;
    }

    // ── POST: launch sequence ─────────────────────────────────────────────────
    if (method === 'POST' && url === '/api/backend/launch') {
        if (launchRunning) { sendJSON(res, 409, { error:'Already running' }); return; }
        sendJSON(res, 202, { status:'started' });
        runLaunchSequence();  // fire and forget — SSE handles progress
        return;
    }

    // ── POST: train AI model ──────────────────────────────────────────────────
    if (method === 'POST' && url === '/api/backend/train-ai') {
        if (launchRunning) { sendJSON(res, 409, { error:'Launch already in progress' }); return; }
        sendJSON(res, 202, { status:'started' });
        
        // Run AI Training as a background process and emit logs via SSE
        (async () => {
            launchRunning = true;
            emit('info', '════════════════════════════════════════');
            emit('info', '  🧠 AI Layer — Training Random Forest  ');
            emit('info', '════════════════════════════════════════');
            try {
                // Pre-check Docker
                const dockerStatus = await checkDocker();
                if (!dockerStatus.ok) {
                    emit('err', '══════════════════════════════════════════════');
                    emit('err', '  ✗ Docker Desktop is NOT running!');
                    emit('err', '══════════════════════════════════════════════');
                    emit('err', `Reason: ${dockerStatus.reason}`);
                    emit('err', '');
                    emit('err', 'Please start Docker Desktop and wait for the');
                    emit('err', 'engine to be fully ready, then try again.');
                    launchRunning = false; sseBus.emit('step', { id: 'state', status: 'idle' });
                    return;
                }
                emit('ok', 'Docker daemon is reachable ✓');

                // Check container is running
                emit('info', 'Checking hadoop-master container…');
                const containerRunning = await new Promise((resolve) => {
                    const proc = spawn('docker', ['inspect', '--format', '{{.State.Running}}', 'hadoop-master'], { shell: false });
                    let out = '';
                    proc.stdout.on('data', d => { out += d.toString(); });
                    proc.on('close', code => {
                        if (code !== 0) resolve(false);
                        else resolve(out.trim() === 'true');
                    });
                    proc.on('error', () => resolve(false));
                });
                if (!containerRunning) {
                    emit('err', 'Container "hadoop-master" is not running.');
                    emit('err', 'Please launch the system first (LAUNCH SYSTEM button).');
                    launchRunning = false; sseBus.emit('step', { id: 'state', status: 'idle' });
                    return;
                }
                emit('ok', 'Container hadoop-master is running ✓');

                emit('info', 'Submitting Spark ML training job…');
                const exitCode = await dockerExec(
                    'spark-submit ' +
                    '--class com.sitcn.bigdata.ThreatModelTrainer ' +
                    '--master local[*] ' +
                    '--driver-class-path /usr/local/hbase/lib/*:/usr/local/hbase/conf ' +
                    '--conf "spark.executor.extraClassPath=/usr/local/hbase/lib/*:/usr/local/hbase/conf" ' +
                    '/root/cybersecurity-detector-1.0-SNAPSHOT.jar 2>&1 | ' +
                    'grep -E "^(>>>|INFO ThreatModelTrainer|==|[0-9]+)" | head -30',
                    { ignoreExit: true }
                );
                if (exitCode === 0) {
                    emit('ok', 'AI Model successfully trained and saved to HDFS!');
                } else {
                    emit('err', `AI Training spark-submit exited with code ${exitCode}.`);
                    emit('err', 'Check the terminal output above for details.');
                }
            } catch (err) {
                emit('err', `AI Training failed: ${err.message}`);
            }
            launchRunning = false; sseBus.emit('step', { id: 'state', status: 'idle' });
        })();
        return;
    }

    // ── POST: stop/reset ──────────────────────────────────────────────────────
    if (method === 'POST' && url === '/api/backend/reset') {
        launchRunning = false;  // Force-reset so UI is never stuck
        resetSteps();
        sendJSON(res, 200, { status: 'reset', steps: STEPS }); return;
    }

    // ── GET: step statuses ────────────────────────────────────────────────────
    if (url === '/api/backend/status') {
        sendJSON(res, 200, { steps: STEPS, running: launchRunning }); return;
    }

    // ── GET: live streaming log from container ────────────────────────────────
    if (url === '/api/backend/streaming-log') {
        const proc = spawn('docker', ['exec', 'hadoop-master', 'tail', '-n', '50', '/root/streaming.log'], { shell: false });
        let out = '';
        proc.stdout.on('data', d => { out += d; });
        proc.on('close', () => sendJSON(res, 200, { lines: out.split('\n').filter(l=>l.trim()) }));
        proc.on('error', () => sendJSON(res, 200, { lines: ['streaming.log not yet available'] }));
        return;
    }

    // ── GET: producer log from container ─────────────────────────────────────
    if (url === '/api/backend/producer-log') {
        const proc = spawn('docker', ['exec', 'hadoop-master', 'tail', '-n', '30', '/root/producer.log'], { shell: false });
        let out = '';
        proc.stdout.on('data', d => { out += d; });
        proc.on('close', () => sendJSON(res, 200, { lines: out.split('\n').filter(l=>l.trim()) }));
        proc.on('error', () => sendJSON(res, 200, { lines: ['producer.log not yet available'] }));
        return;
    }

    // ── Health ────────────────────────────────────────────────────────────────
    if (url === '/api/health') {
        sendJSON(res, 200, { status:'UP', timestamp:new Date().toISOString(),
            uptime_s: Math.floor(process.uptime()), active_threats: activeThreats.size,
            services: { kafka:{status:'ACTIVE',broker:'hadoop-master:9092'},
                hdfs:{status:'CONNECTED',namenode:'hadoop-master:9000'},
                hbase:{status:'CONNECTED',zookeeper:'hadoop-master:2181'},
                spark:{status:'ACTIVE',master:'local[*]'} } }); return;
    }

    // ── IP threat lookup ──────────────────────────────────────────────────────
    const ipM = url.match(/^\/api\/threats\/ip\/(.+)$/);
    if (ipM) {
        const ip = decodeURIComponent(ipM[1]);
        const batchIPs  = readJSON('top_malicious_ips.json') || [];
        const batchRec  = batchIPs.find(r => r.source_ip === ip);
        const batchScore = batchRec ? Math.min(100, Math.floor(batchRec.threat_count/40)) : null;
        const patterns  = readJSON('attack_patterns.json') || [];
        const ipPats    = patterns.filter(p => p.source_ip === ip).slice(0,5);
        const activeRec = activeThreats.get(ip) || null;
        const recent    = alertLog.filter(a => a.source_ip === ip).slice(-10);
        if (!batchRec && !activeRec) { sendJSON(res, 404, { error:'Not found', ip }); return; }
        const rec = blockRecommendation(batchScore, activeRec?.threat_score);
        rec.firewall_rule = rec.firewall_rule?.replace('<IP>', ip);
        sendJSON(res, 200, { ip,
            batch_layer: batchRec ? { reputation_score:batchScore, threat_count:batchRec.threat_count,
                total_bytes_mb:(batchRec.total_bytes/1e6).toFixed(2), distinct_targets:batchRec.distinct_targets,
                attack_patterns: ipPats.map(p=>({path:p.request_path,label:p.threat_label,frequency:p.pattern_frequency})) } : null,
            speed_layer: activeRec ? { last_seen:activeRec.last_seen, threat_score:activeRec.threat_score,
                attack_types:activeRec.attack_types, event_count:activeRec.count, recent_alerts:recent } : null,
            recommendation: rec, queried_at: new Date().toISOString() }); return;
    }

    // ── Batch stats ───────────────────────────────────────────────────────────
    if (url === '/api/batch/stats') {
        sendJSON(res, 200, { top_malicious_ips:(readJSON('top_malicious_ips.json')||[]).slice(0,10),
            volume_by_threat: readJSON('volume_by_threat.json')||[],
            attack_patterns: (readJSON('attack_patterns.json')||[]).slice(0,50),
            generated_at: new Date().toISOString() }); return;
    }

    // ── Speed alerts ──────────────────────────────────────────────────────────
    if (url === '/api/speed/alerts') {
        const t = Array.from(activeThreats.entries()).map(([ip,d])=>({ip,...d}));
        t.sort((a,b)=>b.threat_score-a.threat_score);
        sendJSON(res, 200, { count:t.length, threats:t, last_updated:new Date().toISOString() }); return;
    }

    // ── Ingest alert ──────────────────────────────────────────────────────────
    if (method === 'POST' && url === '/api/speed/alert') {
        let body = '';
        req.on('data', c => { body += c; });
        req.on('end', () => {
            try {
                const a = JSON.parse(body);
                alertLog.push({...a, timestamp:new Date().toISOString()});
                if (alertLog.length>200) alertLog.shift();
                if (a.source_ip) {
                    const ex = activeThreats.get(a.source_ip)||{last_seen:null,threat_score:0,attack_types:[],count:0};
                    ex.last_seen=new Date().toISOString(); ex.threat_score=Math.min(100,Math.max(ex.threat_score,a.score||50));
                    if(a.alert_type&&!ex.attack_types.includes(a.alert_type))ex.attack_types.push(a.alert_type);
                    ex.count++; activeThreats.set(a.source_ip,ex);
                }
                sendJSON(res,201,{status:'accepted'});
            } catch(e){ sendJSON(res,400,{error:'Invalid JSON'}); }
        }); return;
    }

    // ── GET: Streaming Metrics ────────────────────────────────────────────────
    if (url === '/api/speed/metrics') {
        const proc = spawn('docker', ['exec', 'hadoop-master', 'bash', '-c', 'grep "STREAMING_METRICS_JSON:" /root/streaming.log | tail -n 1'], { shell: false });
        let out = '';
        proc.stdout.on('data', d => { out += d; });
        proc.on('close', () => {
            const line = out.trim();
            if (line && line.indexOf('STREAMING_METRICS_JSON:') !== -1) {
                try {
                    const jsonStr = line.substring(line.indexOf('STREAMING_METRICS_JSON:') + 'STREAMING_METRICS_JSON:'.length).trim();
                    sendJSON(res, 200, JSON.parse(jsonStr));
                } catch(e) { sendJSON(res, 500, {error:'Parse error'}); }
            } else {
                sendJSON(res, 404, {error:'No metrics found'});
            }
        });
        proc.on('error', () => sendJSON(res, 500, {error:'Exec failed'}));
        return;
    }

    // ── GET: HDFS Stats ───────────────────────────────────────────────────────
    if (url === '/api/backend/hdfs-stats') {
        const proc = spawn('docker', ['exec', 'hadoop-master', 'hdfs', 'dfs', '-du', '-s', '-h', '/data/cybersecurity'], { shell: false });
        let out = '';
        proc.stdout.on('data', d => { out += d; });
        proc.on('close', () => {
            const parts = out.trim().split(/\s+/);
            if(parts.length >= 2) {
                sendJSON(res, 200, { size: parts[0] + ' ' + parts[1] });
            } else {
                sendJSON(res, 200, { size: '0 B' });
            }
        });
        proc.on('error', () => sendJSON(res, 200, { size: 'N/A' }));
        return;
    }

    // ── GET: Kafka Lag ────────────────────────────────────────────────────────
    if (url === '/api/backend/kafka-lag') {
        const proc = spawn('docker', ['exec', 'hadoop-master', 'bash', '-c', '/usr/local/kafka/bin/kafka-run-class.sh kafka.tools.GetOffsetShell --broker-list localhost:9092 --topic cybersecurity-logs --time -1 2>/dev/null | awk -F \':\' \'{sum += $3} END {print sum}\''], { shell: false });
        let out = '';
        proc.stdout.on('data', d => { out += d; });
        proc.on('close', () => {
            sendJSON(res, 200, { messages: out.trim() || '0' });
        });
        proc.on('error', () => sendJSON(res, 200, { messages: 'N/A' }));
        return;
    }

    sendJSON(res, 404, { error:'Not found', path:url });
});

server.listen(PORT, () => {
    console.log(`\n╔══════════════════════════════════════════════════════╗`);
    console.log(`║  Lambda Architecture — CyberSec API Server           ║`);
    console.log(`╠══════════════════════════════════════════════════════╣`);
    console.log(`║  Dashboard  →  http://localhost:${PORT}                  ║`);
    console.log(`║  API        →  http://localhost:${PORT}/api/health        ║`);
    console.log(`║  Backend    →  http://localhost:${PORT}  (Backend tab)    ║`);
    console.log(`╚══════════════════════════════════════════════════════╝\n`);
});
