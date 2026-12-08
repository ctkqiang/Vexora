# ReconTool

Welcome to your new gem! In this directory, you'll find the files you need to be able to package up your Ruby library into a gem. Put your Ruby code in the file `lib/ReconTool`. To experiment with that code, run `bin/console` for an interactive prompt.

TODO: Delete this and the text above, and describe your gem

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'ReconTool'
```

And then execute:

    $ bundle

Or install it yourself as:

    $ gem install ReconTool

## Usage

ReconTool is a small Metasploit-style framework: tools are self-contained
modules, and you drive them from an interactive console.

```bash
ruby -Ilib exe/recontool
```

```
recon > show modules

Modules
=======

  datadog          Detect Datadog client-side SDKs, intake endpoints and exposed client tokens.
  secrets          Scan a target page and its same-origin scripts for exposed secrets and credentials.

recon > use datadog
Using datadog

recon (datadog) > show options

Module options (datadog)

  Name            Current Setting     Required  Description
  --------------- ------------------ --------  -----------
  TARGET          (unset)             yes       Target URL to scan
  RED_TEAM_NOTE   (unset)             yes       Justification message for the red team / detection tuning
  MAX_REDIRECTS   5                   no        Maximum number of redirects to follow

recon (datadog) > set TARGET https://example.com
recon (datadog) > set RED_TEAM_NOTE authorized local pentest by team
recon (datadog) > run
```

### Secrets module

`secrets` fetches the target page, follows same-origin `<script src="...">`
references, and matches a curated set of secret signatures (AWS, Google,
GitHub, GitLab, Slack, Stripe, Datadog, JWTs, private key blocks, embedded URL
credentials and generic hardcoded assignments). Matched values are **redacted**
in the output.

```bash
ruby -Ilib exe/recontool -x "use secrets; set TARGET https://example.com; set RED_TEAM_NOTE authorized local pentest; run"
```

Each finding reports its `type`, `category`, `confidence`, the redacted `value`
and the source URL/line where it was seen:

```json
{
  "secrets_found": true,
  "summary": { "total": 1, "by_type": { "aws_access_key_id": 1 }, "by_category": { "cloud": 1 } },
  "findings": [
    {
      "type": "aws_access_key_id",
      "category": "cloud",
      "confidence": "high",
      "value": "AKIA**************LE",
      "occurrences": [{ "source": "https://example.com/app.js", "line": 12 }]
    }
  ]
}
```

Set `SCAN_SCRIPTS false` to scan only the target page, and `MAX_SCRIPTS` to cap
how many same-origin scripts are fetched.

### Console commands

| Command | Description |
| --- | --- |
| `show modules` | List available tool modules |
| `use <module>` | Select a module |
| `show options` | Show the selected module's options |
| `set <OPTION> <value>` | Set an option |
| `unset <OPTION>` | Clear an option |
| `run` / `exploit` | Run the selected module |
| `back` | Deselect the current module |
| `help` | Show help |
| `exit` / `quit` | Leave the console |

### Non-interactive

```bash
# Run commands separated by ';'
ruby -Ilib exe/recontool -x "use datadog; set TARGET https://example.com; set RED_TEAM_NOTE authorized local pentest; run"

# Run commands from a file
ruby -Ilib exe/recontool -r recon.rc
```

### Adding a new tool

Drop a file in `lib/ReconTool/modules/`. The module declares its own
environment (options) and implements `run`:

```ruby
module ReconTool
  module Modules
    class MyTool < ReconTool::Module
      describe "mytool", "What this tool does"

      option "TARGET", description: "URL to scan", required: true

      def run
        # return a Hash (rendered as JSON) or raise ReconTool::Error
      end
    end
  end
end
```

It is picked up automatically by the console — no registration step needed.

## Development

After checking out the repo, run `bin/setup` to install dependencies. You can also run `bin/console` for an interactive prompt that will allow you to experiment.

To install this gem onto your local machine, run `bundle exec rake install`. To release a new version, update the version number in `version.rb`, and then run `bundle exec rake release`, which will create a git tag for the version, push git commits and tags, and push the `.gem` file to [rubygems.org](https://rubygems.org).

## Contributing

Bug reports and pull requests are welcome on GitHub at https://github.com/[USERNAME]/ReconTool. This project is intended to be a safe, welcoming space for collaboration, and contributors are expected to adhere to the [Contributor Covenant](http://contributor-covenant.org) code of conduct.

## License

The gem is available as open source under the terms of the [MIT License](https://opensource.org/licenses/MIT).

## Code of Conduct

Everyone interacting in the ReconTool project’s codebases, issue trackers, chat rooms and mailing lists is expected to follow the [code of conduct](https://github.com/[USERNAME]/ReconTool/blob/master/CODE_OF_CONDUCT.md).
