#!/bin/sh
# Rehearse upgrades from tagged prereleases on an isolated Drupal site.
# Arguments: DRUPAL_ROOT MODULE_REPO
set -eu
root=${1:?Drupal root}
repo=${2:?upload_guard repository}
module="$root/web/modules/contrib/upload_guard"
drush="$root/vendor/bin/drush"
files="$root/web/sites/default/files"
test -x "$drush"
test -d "$repo/.git"

copy_tag() {
  tag=$1
  if [ -L "$module" ]; then
    rm "$module"
  else
    rm -rf "$module"
  fi
  mkdir -p "$module"
  git -C "$repo" archive "$tag" | tar -x -C "$module"
}

enable_base() {
  "$drush" -y pm:enable clamav upload_guard
  "$drush" updatedb -y
  "$drush" cache:rebuild
}

export_twice() {
  export_dir=$1
  rm -rf "$export_dir"
  mkdir -p "$export_dir"
  "$drush" config:export -y --destination="$export_dir/one"
  "$drush" config:import -y --source="$export_dir/one"
  "$drush" config:export -y --destination="$export_dir/two"
  diff -rq "$export_dir/one" "$export_dir/two"
}

rollback_dir=$(mktemp -d)
cp -a "$files" "$rollback_dir/files"
if ! grep -q sqlite "$root/web/sites/default/settings.php"; then
  "$drush" sql:dump --result-file="$rollback_dir/before.sql"
fi

for tag in 1.0.0-alpha1 1.0.0-alpha2 1.0.0-alpha3; do
  copy_tag "$tag"
  enable_base
  export_twice "$root/../upgrade-$tag"
done

if [ -L "$module" ]; then
  rm "$module"
else
  rm -rf "$module"
fi
mkdir -p "$module"
git -C "$repo" archive HEAD | tar -x -C "$module"
enable_base
export_twice "$root/../upgrade-current"
"$drush" -y pm:uninstall upload_guard_downloads upload_guard_quarantine upload_guard_storage upload_guard_reports upload_guard

rm -rf "$files"
cp -a "$rollback_dir/files" "$files"
if [ -f "$rollback_dir/before.sql" ]; then
  "$drush" sql:drop -y
  "$drush" sql:cli < "$rollback_dir/before.sql"
fi
echo "upgrade rehearsal finished"
