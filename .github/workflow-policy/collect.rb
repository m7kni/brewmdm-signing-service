# The workflow policy engine, vended from rknightion/.github (vended/workflow-policy/). Do not edit
# a repository's copy. A repository's workflow-policy.yml reads this file from the pull request's
# base commit and runs it in a directory that holds the merge commit as candidate/. It collects the
# workflows and action manifests into audit/ and aborts on the first breach.
require 'fileutils'
require 'json'
require 'open3'
require 'psych'

LINUX = 'ubuntu-24.04'
# Every image a repository may name. A new GitHub-hosted image is added here, not by a repository.
HOSTED_IMAGES = [LINUX, 'ubuntu-24.04-arm', 'ubuntu-26.04', 'ubuntu-26.04-arm', 'macos-26', 'xcode-27'].freeze
# The repository's own audited shared workflow versions and runner exceptions, read from the base
# commit. The sync never writes it, so only a change to the repository can approve either. See
# vended/README.md.
POLICY = '.github/workflow-policy/policy.json'
WORKFLOW = %r{\A\.github/workflows/[^/]+\.ya?ml\z}
MANIFESTS = %w[action.yml action.yaml].freeze
WAIVER = /#\s*(?:(?:zizmor|actionlint)\s*:|(?:arbitre|actionlint|jactionlint)\s+ignore\b)/i
LINT_CONFIGS = %w[
  .github/arbitre.yaml
  .github/arbitre.yml
  .github/actionlint.yaml
  .github/actionlint.yml
].freeze
# The runs-on input is meaningful only for the audited versions of these
# callees, listed by Git blob id so a hub release that leaves a file alone
# needs no new audit.
HUB = 'https://github.com/rknightion/.github.git'
HUB_CALL = %r{\Arknightion/\.github/(\.github/workflows/([^/@]+))@(.+)\z}

def git(*args, missing_ok: false)
  out, _, status = Open3.capture3('git', '-C', 'candidate', *args)
  return out if status.success?
  return nil if missing_ok

  abort "Could not read Git objects (#{args.first})"
end

# Interpret only YAML structure and literal scalars. Do not coerce
# `on` to a YAML 1.1 boolean or accept an ambiguous mapping.
def value(node)
  abort 'YAML aliases and explicit tags are not supported by workflow policy' if
    node.is_a?(Psych::Nodes::Alias) || node.tag
  case node
  when Psych::Nodes::Scalar then node.value
  when Psych::Nodes::Sequence then node.children.map { |child| value(child) }
  when Psych::Nodes::Mapping
    keys = {}
    node.children.each_slice(2).to_h do |key, child|
      abort 'Expected a scalar YAML key' unless key.is_a?(Psych::Nodes::Scalar)
      name = value(key)
      folded = name.downcase
      abort 'Ambiguous YAML key in workflow or action manifest' if name == '<<' || keys[folded]
      keys[folded] = true
      [name, value(child)]
    end
  else abort 'Expected YAML data'
  end
end

def document(data)
  docs = Psych.parse_stream(data).children
  abort 'Expected a single YAML mapping' unless docs.size == 1 && docs.first.root.is_a?(Psych::Nodes::Mapping)
  root = docs.first.root
  [root, value(root)]
end

def field(node, key)
  node.children.each_slice(2).find { |name, _| name.value == key }&.last
end

def waiver_scopes(data, syntax, workflow)
  comments = data.lines(chomp: true).each_with_index.select { |line, _| WAIVER.match?(line) }
  return [] if comments.empty?

  scopes = {}
  # Existing exceptions are on a workflow step's single-line uses.
  # Bind the comment to its workflow triggers and defaults, job,
  # step position and configuration, not just its text.
  if jobs = field(syntax, 'jobs')
    jobs.children.each_slice(2) do |id, job_node|
      next unless steps = field(job_node, 'steps')

      job = workflow.fetch('jobs').fetch(id.value)
      steps.children.each_with_index do |step_node, i|
        next unless use = field(step_node, 'uses')
        next unless use.start_line == use.end_line

        step = job.fetch('steps').fetch(i)
        use_without_pin = step.fetch('uses').sub(/@[0-9a-f]{40}\z/, '@PIN')
        scopes[use.start_line] = [workflow.reject { |key| key == 'jobs' }, id.value,
                                  job.reject { |key| key == 'steps' }, i,
                                  step.merge('uses' => use_without_pin)]
      end
    end
  end
  comments.map do |line, i|
    scope = scopes[i] or abort 'Inline lint exception scope changed'
    [scope, line.sub(/@[0-9a-f]{40} # v[0-9.]+ /, '@PIN ')]
  end
end

def check_action_steps(steps, manifests, path)
  steps.each do |step|
    ref = step['uses']
    next unless ref&.strip&.start_with?('./')

    dir = ref.delete_prefix('./')
    canonical = ref == ref.strip && !dir.include?('\\') &&
                dir.split('/', -1).none? { |part| ['', '.', '..'].include?(part) }
    paths = MANIFESTS.map { |name| dir.empty? ? name : "#{dir}/#{name}" }
    next if canonical && paths.count { |name| manifests.key?(name) } == 1

    warn "Local action reference #{ref.dump} in #{path.dump}"
    abort 'Expected exactly one collected local action manifest'
  end
end

def events(workflow)
  case trigger = workflow.fetch('on')
  when Hash then trigger.keys
  when Array then trigger
  when String then [trigger]
  else abort 'Expected literal workflow triggers'
  end
end

# Fetch history without file contents. A fork's commit can be read
# through its parent repository, so only commits on main count.
def hub_commits
  @hub_commits ||= begin
    _, cloned = Open3.capture2e('git', 'clone', '--quiet', '--bare', '--filter=blob:none',
                                '--single-branch', '--branch', 'main', HUB, 'hub.git')
    abort 'Could not read the shared workflow hub' unless cloned.success?
    commits, listed = Open3.capture2('git', '-C', 'hub.git', 'rev-list', 'main')
    abort 'Could not read the shared workflow hub' unless listed.success?
    commits.split
  end
end

def audited?(ref, audits)
  _, file, name, pin = HUB_CALL.match(ref).to_a
  return false unless blobs = audits[name]

  abort "Shared workflow #{name} must be pinned to a full commit" unless /\A[0-9a-f]{40}\z/.match?(pin)
  abort "Shared workflow #{name} is pinned to a commit outside the hub's main branch" unless
    hub_commits.include?(pin)
  blob, = Open3.capture2('git', '-C', 'hub.git', 'rev-parse', '--verify', '--quiet', "#{pin}:#{file}")
  return true if blobs.include?(blob.strip)

  abort "Shared workflow #{name} changed at the pinned commit and needs a new audit"
end

# {"audited_workflows": {reusable file name => [blob ids]},
#  "runners": {workflow path => {job id => image, or {'matrix' => the exact strategy matrix}}}}
# A declared job must match exactly, and a workflow named in runners is checked whatever its
# triggers are.
def repository_policy(data)
  unless data
    abort "Missing #{POLICY} on the base branch: it lists this repository's audited shared workflow " \
          'versions and runner exceptions'
  end

  policy = JSON.parse(data)
  invalid = "Invalid #{POLICY} on the base branch"
  abort invalid unless policy.is_a?(Hash) && policy.keys.sort == %w[audited_workflows runners]

  audits, runners = policy.values_at('audited_workflows', 'runners')
  abort invalid unless audits.is_a?(Hash) && audits.all? { |name, blobs| audit_list?(name, blobs) }

  valid = runners.is_a?(Hash) && runners.all? do |path, jobs|
    WORKFLOW.match?(path) && jobs.is_a?(Hash) && !jobs.empty? && jobs.values.all? { |rule| runner_rule?(rule) }
  end
  abort invalid unless valid
  policy
rescue JSON::ParserError
  abort "Invalid #{POLICY} on the base branch"
end

def audit_list?(name, blobs)
  /\A[a-z0-9-]+\.yml\z/.match?(name) && blobs.is_a?(Array) &&
    blobs.all? { |blob| blob.is_a?(String) && /\A[0-9a-f]{40}\z/.match?(blob) }
end

def runner_rule?(rule)
  return HOSTED_IMAGES.include?(rule) unless rule.is_a?(Hash)
  return false unless rule.keys == ['matrix'] && rule['matrix'].is_a?(Hash) && rule['matrix'].keys == ['include']

  legs = rule['matrix']['include']
  legs.is_a?(Array) && !legs.empty? && legs.all? { |leg| leg.is_a?(Hash) && HOSTED_IMAGES.include?(leg['runner']) }
end

def declared?(job, rule)
  return false if job.key?('uses')
  return job['runs-on'] == rule unless rule.is_a?(Hash)

  job['runs-on'] == '${{ matrix.runner }}' && job.dig('strategy', 'matrix') == rule['matrix']
end

def hosted?(path, id, job, workflows, policy)
  if (rule = policy['runners'].dig(path, id))
    return declared?(job, rule)
  end

  if ref = job['uses']
    if ref.start_with?('./')
      # Each workflow_call is checked in its own right, including
      # further reusable calls, with no caller inputs trusted.
      callee = workflows[ref.delete_prefix('./')]
      return callee && events(callee.last).include?('workflow_call')
    end
    return job.dig('with', 'runs-on') == LINUX && audited?(ref, policy['audited_workflows'])
  end
  job['runs-on'] == LINUX
end

base = ENV.fetch('BASE')
abort 'Expected the pull request merge commit' unless git('rev-parse', 'HEAD^1').strip == base
policy = repository_policy(git('show', "#{base}:#{POLICY}", missing_ok: true))
workflows = {}
manifests = {}
git('ls-tree', '-rz', 'HEAD').split("\0").each do |entry|
  info, path = entry.split("\t", 2)
  workflow = WORKFLOW.match?(path)
  next unless workflow || MANIFESTS.include?(File.basename(path))

  mode, kind, oid = info.split
  abort 'Workflow and action manifests must be regular files' unless
    %w[100644 100755].include?(mode) && kind == 'blob'
  data = git('cat-file', 'blob', oid)
  syntax, parsed = document(data)
  (workflow ? workflows : manifests)[path] = [syntax, parsed]
  if (current = waiver_scopes(data, syntax, parsed)).any?
    old = git('show', "#{base}:#{path}", missing_ok: true)
    previous = old ? waiver_scopes(old, *document(old)) : []
    current.each do |scope|
      index = previous.index(scope)
      unless index
        warn "Lint waiver in #{path.dump} needs a separate policy change"
        abort 'Inline lint exception scope changed'
      end
      previous.delete_at(index)
    end
  end
  dest = File.join('audit', path)
  FileUtils.mkdir_p(File.dirname(dest))
  File.binwrite(dest, data)
end

manifests.each do |path, (_, action)|
  check_action_steps(action.dig('runs', 'steps') || [], manifests, path)
end
workflows.each do |path, (_, workflow)|
  # Only push, scheduled and manual workflows are exempt. For
  # example, issue comments and workflow_run can follow a PR too.
  triggers = events(workflow)
  needs_hosted = policy['runners'].key?(path) || triggers.empty? || !(triggers - %w[push schedule workflow_dispatch]).empty?
  workflow.fetch('jobs').each do |id, job|
    check_action_steps(job.fetch('steps', []), manifests, path)
    next unless needs_hosted && !hosted?(path, id, job, workflows, policy)

    warn "Workflow job #{id.dump} in #{path.dump}"
    abort 'Expected an approved GitHub-hosted runner'
  end
end
config = nil
LINT_CONFIGS.each do |path|
  data = git('show', "#{base}:#{path}", missing_ok: true)
  if data
    config = [path, data]
    break
  end
end
abort 'Missing .github/arbitre.yaml or .github/actionlint.yaml on the base branch' unless config
File.binwrite("audit/#{config[0]}", config[1])
