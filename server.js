const express = require('express');
const cors = require('cors');
const Docker = require('dockerode');
const fs = require('fs/promises');
const path = require('path');
const os = require('os');
const { PassThrough } = require('stream');
const crypto = require('crypto');

const app = express();
const port = 3000;
const docker = new Docker();

// Constants
const MAX_TOTAL_BUILD_LOG = 200 * 1024; // 200 KB
const BUILD_TIMEOUT_MS = 2 * 60 * 1000; // 2 minutes

// Simple sanitizer: reject traversal in filenames
function isSafeFileName(name) {
    return !name.includes('..') && path.basename(name) === name;
}

// Enhanced validation for C# projects
async function validateCSharpBuild(tempDir, sourceFiles) {
    // Check for required .csproj file
    const csprojFiles = Object.keys(sourceFiles).filter(f => f.endsWith('.csproj'));
    if (csprojFiles.length === 0) {
        throw new Error('No .csproj file found in source files. C# build requires a project file.');
    }

    // Check if .csproj file exists on disk
    for (const csprojFile of csprojFiles) {
        const csprojPath = path.join(tempDir, csprojFile);
        try {
            await fs.access(csprojPath);
        } catch (err) {
            throw new Error(`Required .csproj file '${csprojFile}' not found on disk.`);
        }
    }

    return true;
}

// Helper function to check if wildcard pattern matches any source files
function checkWildcardPattern(pattern, sourceFiles) {
    // Convert wildcard pattern to regex
    const regexPattern = pattern
        .replace(/\./g, '\\.')  // Escape dots
        .replace(/\*/g, '.*');  // Replace * with .*
    
    const regex = new RegExp(`^${regexPattern}$`, 'i');
    
    // Check if any source file matches the pattern
    return Object.keys(sourceFiles).some(fileName => regex.test(fileName));
}

// Enhanced Dockerfile sanitization with wildcard pattern support
async function sanitizeDockerfile(dockerfileContent, tempDir, sourceFiles) {
    const lines = dockerfileContent.split('\n');
    const filteredLines = [];

    for (const line of lines) {
        // Handle multi-stage COPY commands (COPY --from=stage source dest)
        const multiStageCopyMatch = line.match(/^\s*COPY\s+--from=(\S+)\s+(\S+)\s+(\S+)/i);
        if (multiStageCopyMatch) {
            // This is a valid multi-stage COPY, keep it
            filteredLines.push(line);
            continue;
        }

        // Handle regular COPY commands
        const copyMatch = line.match(/^\s*COPY\s+(\S+)\s+(\S+)/i);
        if (copyMatch) {
            const srcPattern = copyMatch[1];

            // Skip if it's a malformed command (like --from=build as filename)
            if (srcPattern.startsWith('--from=')) {
                console.warn(`[WARN] Malformed COPY command detected: ${line}, removing.`);
                continue;
            }

            // Skip array-like syntax that got malformed
            if (srcPattern.startsWith('[') || srcPattern.includes(',')) {
                console.warn(`[WARN] Malformed COPY syntax detected: ${line}, removing.`);
                continue;
            }

            // Handle wildcard patterns (like *.csproj, *.cs, etc.)
            if (srcPattern.includes('*')) {
                const hasMatchingFiles = checkWildcardPattern(srcPattern, sourceFiles);
                if (!hasMatchingFiles) {
                    console.warn(`[WARN] Dockerfile COPY wildcard '${srcPattern}' matches no files, removing this COPY line.`);
                    continue;
                } else {
                    console.log(`[INFO] Dockerfile COPY wildcard '${srcPattern}' matches existing files, keeping line.`);
                }
            } else {
                // Handle exact filename matches
                const srcExistsInSourceFiles = Object.hasOwn(sourceFiles, srcPattern);
                const srcExistsOnDisk = await fs.access(path.join(tempDir, srcPattern)).then(() => true).catch(() => false);

                if (!srcExistsInSourceFiles && !srcExistsOnDisk) {
                    console.warn(`[WARN] Dockerfile COPY references missing file '${srcPattern}', removing this COPY line.`);
                    continue;
                }
            }
        }
        filteredLines.push(line);
    }

    return filteredLines.join('\n');
}

/**
 * Builds the Docker image, optionally disabling BuildKit.
 * Returns { buildLog, builtImageId, usedBuildKit }.
 */
async function attemptBuild(tempDir, sourceFiles, imageName, disableBuildKit = false) {
    if (disableBuildKit) {
        process.env.DOCKER_BUILDKIT = '0';
    } else {
        delete process.env.DOCKER_BUILDKIT;
    }

    const stream = await docker.buildImage(
        {
            context: tempDir,
            src: Object.keys(sourceFiles).concat(['Dockerfile'])
        },
        { t: imageName }
    );

    let buildLog = '';
    let builtImageId = null;

    await new Promise((resolve, reject) => {
        docker.modem.followProgress(
            stream,
            (err, result) => {
                if (err) return reject(err);
                if (Array.isArray(result)) {
                    for (const evt of result) {
                        if (evt.aux && (evt.aux.ID || evt.aux.id)) {
                            builtImageId = evt.aux.ID || evt.aux.id;
                        }
                        if (evt.stream) buildLog += evt.stream;
                        if (evt.error) buildLog += evt.error;
                    }
                }
                resolve();
            },
            event => {
                if (event.stream) buildLog += event.stream;
                if (event.error) buildLog += event.error;
                if (buildLog.length > MAX_TOTAL_BUILD_LOG) {
                    buildLog = buildLog.slice(-MAX_TOTAL_BUILD_LOG);
                }
            }
        );
    });

    return { buildLog, builtImageId, usedBuildKit: !disableBuildKit };
}

/**
 * Waits for a Docker image to be available by polling with backoff.
 */
async function waitForImage(imageName, retries = 20, interval = 500) {
    console.log(`Waiting for image '${imageName}' to become available (fallback)...`);
    for (let i = 0; i < retries; i++) {
        try {
            const image = docker.getImage(imageName);
            await image.inspect();
            console.log(`Image '${imageName}' is ready via tag.`);
            return;
        } catch (err) {
            if (err.statusCode === 404) {
                await new Promise(r => setTimeout(r, interval));
                interval = Math.min(3000, interval * 1.5);
            } else {
                throw err;
            }
        }
    }
    throw new Error(`Image '${imageName}' did not appear after ${retries} retries.`);
}

app.use(cors()); // In production restrict origin
app.use(express.json({ limit: '15mb' }));

app.post('/execute-docker', async (req, res) => {
    const { dockerfile, sourceFiles } = req.body;

    if (!dockerfile || !sourceFiles || typeof sourceFiles !== 'object') {
        return res.status(400).json({ error: 'dockerfile and sourceFiles object are required.' });
    }

    if (typeof dockerfile !== 'string' || Buffer.byteLength(dockerfile, 'utf8') === 0) {
        return res.status(400).json({ error: 'Invalid Dockerfile.' });
    }

    for (const [fileName, content] of Object.entries(sourceFiles)) {
        if (!isSafeFileName(fileName)) {
            return res.status(400).json({ error: `Invalid file name: ${fileName}` });
        }
        if (typeof content !== 'string') {
            return res.status(400).json({ error: `Invalid content for file: ${fileName}` });
        }
    }

    const randomSuffix = crypto.randomBytes(4).toString('hex');
    const imageName = `migration-test-${Date.now().toString(36)}-${randomSuffix}:latest`;
    let tempDir;
    let buildTimeoutHandle;
    let runTimeoutHandle;
    let combinedBuildLog = '';
    let finalImageNameTag = imageName;

    try {
        tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'docker-context-'));

        // Write source files first so sanitizeDockerfile can check files on disk if needed
        for (const [fileName, content] of Object.entries(sourceFiles)) {
            await fs.writeFile(path.join(tempDir, fileName), content);
        }

        // Add validation for C# projects
        if (Object.keys(sourceFiles).some(f => f.endsWith('.csproj'))) {
            console.log('[INFO] Detected C# project, validating requirements...');
            await validateCSharpBuild(tempDir, sourceFiles);
        }

        // Sanitize Dockerfile removing COPY for missing files
        const sanitizedDockerfile = await sanitizeDockerfile(dockerfile, tempDir, sourceFiles);
        await fs.writeFile(path.join(tempDir, 'Dockerfile'), sanitizedDockerfile);

        console.log(`[INFO] Building image '${imageName}' from context ${tempDir}`);
        console.log(`[DEBUG] Source files: ${Object.keys(sourceFiles).join(', ')}`);

        let imageAvailable = false;
        let builtImageId = null;

        // First attempt with BuildKit enabled (default)
        try {
            const result = await Promise.race([
                attemptBuild(tempDir, sourceFiles, imageName, false),
                new Promise((_, rej) => {
                    buildTimeoutHandle = setTimeout(() => rej(new Error('Docker build timed out')), BUILD_TIMEOUT_MS);
                })
            ]);
            clearTimeout(buildTimeoutHandle);

            combinedBuildLog += result.buildLog;
            builtImageId = result.builtImageId;
            console.log(`[INFO] First build attempt completed (BuildKit=${result.usedBuildKit}). Extracted image ID: ${builtImageId || 'none'}`);

            if (builtImageId) {
                try {
                    await docker.getImage(builtImageId).inspect();
                    imageAvailable = true;
                    // Retag to ensure expected tag
                    try {
                        await docker.getImage(builtImageId).tag({
                            repo: imageName.split(':')[0],
                            tag: imageName.split(':')[1]
                        });
                    } catch (e) {
                        console.warn(`[WARN] Retagging image ID failed: ${e.message}`);
                    }
                } catch (e) {
                    console.warn(`[WARN] Could not inspect image ID '${builtImageId}': ${e.message}`);
                }
            }

            if (!imageAvailable) {
                const probe = await docker.listImages({ filters: { reference: [imageName] } });
                if (probe.length > 0) {
                    imageAvailable = true;
                }
            }

            if (!imageAvailable) {
                try {
                    await waitForImage(imageName);
                    imageAvailable = true;
                } catch (e) {
                    console.warn('[WARN] waitForImage fallback failed:', e.message);
                }
            }
        } catch (firstErr) {
            clearTimeout(buildTimeoutHandle);
            console.warn('[WARN] First build attempt failed or produced no usable image:', firstErr.message);
        }

        // If still not available, retry with BuildKit disabled
        if (!imageAvailable) {
            console.log('[INFO] Retrying build with BuildKit disabled.');
            try {
                const fallback = await attemptBuild(tempDir, sourceFiles, imageName, true);
                combinedBuildLog += '\n\n--- RETRY WITHOUT BUILDKIT ---\n\n' + fallback.buildLog;
                builtImageId = fallback.builtImageId;
                console.log(`[INFO] Second build attempt completed (BuildKit=${fallback.usedBuildKit}). Extracted image ID: ${builtImageId || 'none'}`);

                if (builtImageId) {
                    try {
                        await docker.getImage(builtImageId).inspect();
                        imageAvailable = true;
                        try {
                            await docker.getImage(builtImageId).tag({
                                repo: imageName.split(':')[0],
                                tag: imageName.split(':')[1]
                            });
                        } catch {}
                    } catch (e) {
                        console.warn(`[WARN] Could not inspect fallback image ID '${builtImageId}': ${e.message}`);
                    }
                }

                if (!imageAvailable) {
                    const probe2 = await docker.listImages({ filters: { reference: [imageName] } });
                    if (probe2.length > 0) imageAvailable = true;
                }

                if (!imageAvailable) {
                    await waitForImage(imageName);
                    imageAvailable = true;
                }
            } catch (secondErr) {
                console.warn('[ERROR] Second build attempt failed:', secondErr.message);
            }
        }

        if (!imageAvailable) {
            console.error('[ERROR] Image did not materialize after build attempts. Full build log below:');
            console.error(combinedBuildLog);
            
            // Provide specific error guidance
            let errorMessage = `Image '${imageName}' did not appear after build attempts.`;
            if (combinedBuildLog.includes('MSB1003')) {
                errorMessage += '\n\nC# Build Issue: Missing project file or malformed project structure. Ensure the AI generated a complete .csproj file with all necessary dependencies.';
            }
            
            throw new Error(errorMessage);
        }

        // Run container
        console.log(`[INFO] Running container from image '${imageName}'`);
        const stdout = new PassThrough();
        const stderr = new PassThrough();
        let combinedRunLogs = '';
        const appendChunk = chunk => {
            combinedRunLogs += chunk.toString('utf8');
            if (combinedRunLogs.length > MAX_TOTAL_BUILD_LOG) {
                combinedRunLogs = combinedRunLogs.slice(-MAX_TOTAL_BUILD_LOG);
            }
        };
        stdout.on('data', appendChunk);
        stderr.on('data', appendChunk);

        const runPromise = docker.run(
            imageName,
            [],
            [stdout, stderr],
            {
                HostConfig: { 
                    AutoRemove: true,
                    Memory: 512 * 1024 * 1024, // 512MB limit
                    CpuQuota: 50000 // 50% CPU limit
                }
            }
        );

        const runResult = await Promise.race([
            runPromise,
            new Promise((_, rej) => {
                runTimeoutHandle = setTimeout(() => rej(new Error('Container execution timed out')), BUILD_TIMEOUT_MS);
            })
        ]);
        clearTimeout(runTimeoutHandle);

        const [result] = runResult;
        console.log('[INFO] Container finished with status code:', result.StatusCode);

        res.json({
            image: imageName,
            exitCode: result.StatusCode,
            buildLog: combinedBuildLog.slice(0, MAX_TOTAL_BUILD_LOG),
            runLog: combinedRunLogs
        });

    } catch (err) {
        console.error('[ERROR] Docker execution error:', err);
        if (!res.headersSent) {
            // Enhanced error messages
            let errorMessage = err.message || 'Error during Docker build/run.';
            
            if (err.message && err.message.includes('csproj')) {
                errorMessage += '\n\nTip: Ensure the AI generated a complete .csproj file with all necessary dependencies and that all COPY commands in the Dockerfile reference existing files.';
            }
            
            res.status(500).json({ error: errorMessage });
        }
    } finally {
        if (tempDir) {
            try {
                await fs.rm(tempDir, { recursive: true, force: true });
                console.log(`[INFO] Cleaned up temp directory: ${tempDir}`);
            } catch (cleanupErr) {
                console.warn(`[WARN] Failed to remove temp directory ${tempDir}:`, cleanupErr.message);
            }
        }
        try {
            const image = docker.getImage(finalImageNameTag);
            await image.remove({ force: true });
            console.log(`[INFO] Removed image: ${finalImageNameTag}`);
        } catch (cleanupErr) {
            console.warn(`[WARN] Could not remove image ${finalImageNameTag}:`, cleanupErr.message);
        }
    }
});

app.listen(port, () => {
    console.log(`Docker Bridge Server listening at http://localhost:${port}`);
});
