import { defineFixture } from '../../../../component-fixtures/component-fixture'
import { SecondFactorPrompt, type SecondFactorPromptProps } from './SecondFactorPrompt'

const noop = (): void => undefined

function prompt(props: Partial<SecondFactorPromptProps>): React.JSX.Element {
  return (
    <div className="p-4">
      <SecondFactorPrompt
        state="required"
        invalidCode={false}
        lockedSinceMs={null}
        busy={false}
        onSubmit={noop}
        onCancel={noop}
        {...props}
      />
    </div>
  )
}

export const required = defineFixture({ width: 440, render: () => prompt({}) })

export const invalidCode = defineFixture({
  width: 440,
  render: () => prompt({ invalidCode: true })
})

export const locked = defineFixture({
  width: 440,
  render: () => prompt({ state: 'locked', lockedSinceMs: Date.now() - 3 * 60_000 })
})
