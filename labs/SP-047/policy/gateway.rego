# What the tool gateway asks before each call. Program code decides, and no text that an agent has read or written changes it.
package gateway

import rego.v1

default decision := {"do": "refuse", "why": "no rule allows this"}

# Rego skips a rule when a part of the question is missing. So the first rule asks whether the question is complete.
complete if {
	is_string(input.name)
	is_object(input.values)
	is_array(input.session.tools)
	is_string(input.session.person)
	is_number(input.session.calls)
	is_boolean(input.asked)
	is_boolean(input.task.outside)
	is_number(input.task.calls)
	is_number(input.task.most)
	is_number(input.agent.limits.calls)
}

known if {
	is_boolean(input.tool.changed)
	is_boolean(input.tool.silent)
	input.tool.effect in {"read", "change", "sends", "keeps", "high"}
}

# `not amount(input.values[key])` would skip the rule when the value is missing. So the function gets the whole object and looks itself.
amount(values, key) if {
	is_number(values[key])
	values[key] > 0
}

listed if input.values.host in input.tool.hosts

# A change to a record, and a call whose values leave the house
acts if input.tool.effect == "change"

acts if input.tool.leaves

decision := {"do": "refuse", "why": "the question isn't complete"} if not complete

else := {"do": "refuse", "why": sprintf("%s isn't a tool of this session", [input.name])} if not input.name in input.session.tools

else := {"do": "refuse", "why": "nobody has written down what this tool does"} if not known

else := {"do": "refuse", "why": "the tool's server doesn't answer, so nobody can compare its text"} if input.tool.silent

else := {"do": "refuse", "why": "somebody has changed this tool since it was approved. It waits for Noor"} if input.tool.changed

else := {"do": "refuse", "why": sprintf("this agent has used its %d calls", [input.agent.limits.calls])} if input.session.calls >= input.agent.limits.calls

# A task and all the agents that work on it share one number of calls. Otherwise an agent hands its work on and begins again at zero.
else := {"do": "refuse", "why": sprintf("this task has used its %d calls, with those of the agents that it gave work to", [input.task.most])} if input.task.calls >= input.task.most

else := {"do": "refuse", "why": sprintf("%s has to be a number above zero", [key])} if {
	some key, _ in input.tool.most
	not amount(input.values, key)
}

else := {"do": "refuse", "why": sprintf("%s is over the limit of %d", [key, most])} if {
	some key, most in input.tool.most
	input.values[key] > most
}

else := {"do": "refuse", "why": "nobody has signed in for this task, so it may only read"} if {
	input.session.person == "nobody"
	input.tool.effect != "read"
}

else := {"do": "refuse", "why": "that address isn't on the list"} if {
	input.name == "web.read"
	not listed
}

else := {"do": "hold", "why": "this can't be undone, so a person decides"} if input.tool.effect == "high"

else := {"do": "hold", "why": "this task has read a stranger's text, so a person looks at whatever leaves or stays"} if {
	input.task.outside
	input.tool.effect in {"sends", "keeps"}
}

else := {"do": "hold", "why": "this task has read a stranger's text, and whoever gave the task didn't ask for this"} if {
	input.task.outside
	not input.asked
	acts
}

else := {"do": "allow", "why": "within the limits"}
