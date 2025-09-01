mitmdump -s passthru_mirror_raw.py \
  --set 'forward_base=http://192.168.86.62:8000' \
  --set 'patterns=http://192.168.86.62:2000/*'