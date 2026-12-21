#!/bin/sh
# Armazenamento S3 do Langfuse (eventos e mídia) com SeaweedFS: o MinIO saiu do Docker Hub.
# Um processo só (master, volume, filer e gateway S3), credencial do .env e o bucket criado
# na subida. Fica pronto (healthcheck) quando o bucket existe.
set -eu
: "${S3_SECRET:?S3_SECRET ausente}"
mkdir -p /data /tmp/seaweed
cat > /tmp/seaweed/s3.json <<JSON
{"identities":[{"name":"langfuse","credentials":[{"accessKey":"langfuse","secretKey":"$S3_SECRET"}],
 "actions":["Admin","Read","Write","List","Tagging"]}]}
JSON
rm -f /tmp/seaweed/ready
weed server -dir=/data -ip=127.0.0.1 -ip.bind=0.0.0.0 -master.volumeSizeLimitMB=64 -volume.max=16 \
  -filer -s3 -s3.port=9000 -s3.config=/tmp/seaweed/s3.json &
pid=$!
i=0
until echo "s3.bucket.list" | weed shell -master=127.0.0.1:9333 >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "seaweedfs não subiu"; exit 1; }
  sleep 1
done
echo "s3.bucket.list" | weed shell -master=127.0.0.1:9333 2>/dev/null | grep -q langfuse \
  || echo "s3.bucket.create -name langfuse" | weed shell -master=127.0.0.1:9333
touch /tmp/seaweed/ready
wait $pid
