import { Stack } from 'aws-cdk-lib';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import { Construct } from 'constructs';

// One constant, used by two constructs.
const SHARED_ROLE = 'arn:aws:iam::111122223333:role/shared';

export class AppStack extends Stack {
  constructor(scope: Construct, id: string) {
    super(scope, id);
    const code = lambda.Code.fromInline('x');
    const bucket = 'logs';

    // A literal in one place: edited.
    new lambda.CfnFunction(this, 'Unique', {
      code: { zipFile: 'x' },
      role: 'arn:aws:iam::111122223333:role/unique',
    });

    // The constant is one literal and two constructs: one edit clears both.
    new lambda.CfnFunction(this, 'First', { code: { zipFile: 'x' }, role: SHARED_ROLE });
    new lambda.CfnFunction(this, 'Second', { code: { zipFile: 'x' }, role: SHARED_ROLE });

    // A literal with an interpolation of its own: the `${` is escaped.
    new lambda.CfnFunction(this, 'Interpolated', {
      code: { zipFile: 'x' },
      role: 'arn:aws:iam::111122223333:role/${bucket}',
    });

    // The value comes from cdk.json, not from the source.
    new lambda.CfnFunction(this, 'FromContext', {
      code: { zipFile: 'x' },
      role: this.node.tryGetContext('contextRole'),
    });

    // The literal is in a comparison: a token cannot stand there.
    const guard = this.node.tryGetContext('guardRole');
    new lambda.CfnFunction(this, 'Guarded', {
      code: { zipFile: 'x' },
      role: guard === 'arn:aws:iam::111122223333:role/guard' ? guard : 'none',
    });
    void code;
    void bucket;
  }
}
