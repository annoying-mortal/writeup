# 修改全局变量名

var_names=("func_List" "BoleanFlag" "RealFlag")

random_string() {
  length=16
  chars="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  new_string="sub"
  for i in $(seq 1 $length); do
    rand_index=$((RANDOM % ${#chars}))
    new_string+="${chars:$rand_index:1}"
  done
  echo "$new_string"
}

for name in "${var_names[@]}"; do
  new_name=$(random_string)
  echo "Renaming $name to $new_name"
  sed -i "s/\b$name\b/$new_name/g" app.py
done

# 启动 python

python3 app.py